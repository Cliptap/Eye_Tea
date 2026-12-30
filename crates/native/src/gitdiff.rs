//! F9: diff Git local entre ramas/commits y cruce con los hallazgos actuales.
//!
//! Usa `git2` en modo solo lectura sobre el repositorio local. El diff sirve
//! para dos cosas:
//! - indicar qué archivos cambiaron entre dos referencias (base y head);
//! - señalar los hallazgos del assessment actual que caen en archivos
//!   modificados, de modo que el retest dirigido (F8) pueda distinguir
//!   hallazgos corregidos con cambio de código de los que desaparecieron sin
//!   cambios detectados en el diff.
//!
//! No ejecuta hooks, filtros ni comandos externos; no lee credenciales ni
//! modifica el repositorio.

use crate::NativeFinding;
use git2::{Delta, DiffOptions, Repository};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const MAX_CHANGED_FILES: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GitDiffOptions {
    /// Referencia base (rama, tag, commit, HEAD~1...). Vacía: padre de HEAD
    /// (o árbol vacío si HEAD es el primer commit).
    #[serde(default)]
    pub base: Option<String>,
    /// Referencia head. Vacía: HEAD. Si se indica head sin base, la base es
    /// HEAD para comparar HEAD con la rama/commit indicado.
    #[serde(default)]
    pub head: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChangedFile {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    /// `added`, `modified`, `deleted`, `renamed`, `copied`, `typechange`, `other`.
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitDiffFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub module: String,
    pub file: String,
    pub change_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitDiffSummary {
    pub base_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    pub head_ref: String,
    pub head_commit: String,
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub renamed: usize,
    pub other: usize,
    pub changed_files: Vec<ChangedFile>,
    pub truncated: bool,
    pub findings_in_changes: Vec<GitDiffFinding>,
}

#[derive(Debug, Clone)]
pub struct GitDiffOutcome {
    pub diff: Option<GitDiffSummary>,
    pub observations: Vec<String>,
    pub summary: String,
}

fn resolve_commit(repo: &Repository, spec: &str) -> Result<git2::Oid, String> {
    let object = repo
        .revparse_single(spec)
        .map_err(|error| format!("No se pudo resolver la referencia Git '{spec}': {error}"))?;
    let commit = object
        .peel_to_commit()
        .map_err(|error| format!("La referencia Git '{spec}' no apunta a un commit: {error}"))?;
    Ok(commit.id())
}

fn delta_status(delta: Delta) -> &'static str {
    match delta {
        Delta::Added => "added",
        Delta::Modified => "modified",
        Delta::Deleted => "deleted",
        Delta::Renamed => "renamed",
        Delta::Copied => "copied",
        Delta::Typechange => "typechange",
        _ => "other",
    }
}

fn path_text(path: Option<&Path>) -> String {
    path.map(|value| value.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

/// Calcula el diff entre `base` y `head` y lo cruza con los hallazgos actuales.
pub fn assess(
    root: &Path,
    options: &GitDiffOptions,
    findings: &[NativeFinding],
) -> Result<GitDiffOutcome, String> {
    let repo = match Repository::open(root) {
        Ok(repo) => repo,
        Err(_) => {
            return Ok(GitDiffOutcome {
                diff: None,
                observations: vec![
                    "Diff Git: la carpeta analizada no es un repositorio Git (o no se pudo abrir); no se calculó diff.".to_string(),
                ],
                summary: "Diff Git: sin repositorio Git en la carpeta analizada.".to_string(),
            });
        }
    };

    let head_spec = options
        .head
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("HEAD");
    let head_commit = resolve_commit(&repo, head_spec)?;
    let base_spec_input = options
        .base
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let (base_label, base_commit) = if let Some(base) = base_spec_input {
        (base.to_string(), Some(resolve_commit(&repo, base)?))
    } else if head_spec == "HEAD" {
        // Por defecto: comparar HEAD con su primer padre. Si es el primer
        // commit, comparar contra el árbol vacío.
        let commit = repo.find_commit(head_commit).map_err(|error| error.to_string())?;
        if commit.parent_count() > 0 {
            (
                "HEAD~1".to_string(),
                Some(commit.parent_id(0).map_err(|error| error.to_string())?),
            )
        } else {
            ("(vacío)".to_string(), None)
        }
    } else {
        // Head explícito sin base: comparar HEAD con esa rama/commit.
        ("HEAD".to_string(), Some(resolve_commit(&repo, "HEAD")?))
    };

    let head_tree = repo
        .find_commit(head_commit)
        .map_err(|error| format!("No se pudo leer el commit head: {error}"))?
        .tree()
        .map_err(|error| format!("No se pudo leer el árbol head: {error}"))?;
    let base_tree = match base_commit {
        Some(oid) => Some(
            repo.find_commit(oid)
                .map_err(|error| format!("No se pudo leer el commit base: {error}"))?
                .tree()
                .map_err(|error| format!("No se pudo leer el árbol base: {error}"))?,
        ),
        None => None,
    };

    let mut diff_options = DiffOptions::new();
    diff_options.include_typechange(true);
    let diff = repo
        .diff_tree_to_tree(base_tree.as_ref(), Some(&head_tree), Some(&mut diff_options))
        .map_err(|error| format!("No se pudo calcular el diff Git: {error}"))?;

    let mut added = 0usize;
    let mut modified = 0usize;
    let mut deleted = 0usize;
    let mut renamed = 0usize;
    let mut other = 0usize;
    let mut changed_files: Vec<ChangedFile> = Vec::new();
    let mut total = 0usize;
    let mut path_status: BTreeMap<String, String> = BTreeMap::new();

    for delta in diff.deltas() {
        let status = delta_status(delta.status());
        match status {
            "added" => added += 1,
            "modified" => modified += 1,
            "deleted" => deleted += 1,
            "renamed" | "copied" => renamed += 1,
            _ => other += 1,
        }
        total += 1;
        let new_path = path_text(delta.new_file().path());
        let old_path = path_text(delta.old_file().path());
        let old_path = if old_path.is_empty() || old_path == new_path {
            None
        } else {
            Some(old_path)
        };
        if !new_path.is_empty() {
            path_status.insert(new_path.clone(), status.to_string());
        }
        if let Some(old) = &old_path {
            path_status.insert(old.clone(), status.to_string());
        }
        if changed_files.len() < MAX_CHANGED_FILES {
            changed_files.push(ChangedFile {
                path: new_path,
                old_path,
                status: status.to_string(),
            });
        }
    }

    let mut findings_in_changes: Vec<GitDiffFinding> = Vec::new();
    for finding in findings {
        let Some(file) = finding.file.as_deref() else {
            continue;
        };
        let normalized = file.replace('\\', "/");
        if let Some(status) = path_status.get(&normalized) {
            findings_in_changes.push(GitDiffFinding {
                id: finding.id.clone(),
                title: finding.title.clone(),
                severity: finding.severity.clone(),
                module: finding.module.clone(),
                file: normalized,
                change_status: status.clone(),
            });
        }
    }

    let truncated = total > MAX_CHANGED_FILES;
    let summary = GitDiffSummary {
        base_ref: base_label,
        base_commit: base_commit.map(|oid| oid.to_string()),
        head_ref: head_spec.to_string(),
        head_commit: head_commit.to_string(),
        added,
        modified,
        deleted,
        renamed,
        other,
        changed_files,
        truncated,
        findings_in_changes,
    };
    let mut observations = Vec::new();
    observations.push(format!(
        "Diff Git {}..{} ({}..{}): {} archivo(s) cambiado(s) ({} añadidos, {} modificados, {} eliminados, {} renombrados/copiados, {} otros); {} hallazgo(s) actuales caen en archivos modificados.",
        summary.base_ref,
        summary.head_ref,
        summary
            .base_commit
            .as_deref()
            .map(|value| &value[..value.len().min(12)])
            .unwrap_or("vacío"),
        &summary.head_commit[..summary.head_commit.len().min(12)],
        total,
        summary.added,
        summary.modified,
        summary.deleted,
        summary.renamed,
        summary.other,
        summary.findings_in_changes.len()
    ));
    if summary.truncated {
        observations.push(format!(
            "Diff Git: se listan los primeros {MAX_CHANGED_FILES} archivos cambiados; los conteos incluyen el total."
        ));
    }
    let summary_text = format!(
        "Diff Git {}..{}: {} archivo(s) cambiado(s); {} hallazgo(s) en archivos modificados.",
        summary.base_ref,
        summary.head_ref,
        total,
        summary.findings_in_changes.len()
    );
    Ok(GitDiffOutcome {
        diff: Some(summary),
        observations,
        summary: summary_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use git2::{IndexAddOption, Oid, Repository, Signature};
    use std::fs;
    use std::path::PathBuf;

    fn temp_repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("harness-gitdiff-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn git_repo(dir: &Path) -> Repository {
        let repo = Repository::init(dir).unwrap();
        {
            let mut config = repo.config().unwrap();
            config.set_str("user.name", "Test").unwrap();
            config.set_str("user.email", "test@example.com").unwrap();
        }
        repo
    }

    fn write_rel(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn commit_all(repo: &Repository, dir: &Path, message: &str) -> Oid {
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"].iter(), IndexAddOption::DEFAULT, None)
            .unwrap();
        let mut removed: Vec<String> = Vec::new();
        for entry in index.iter() {
            let rel = String::from_utf8_lossy(&entry.path).to_string();
            if !dir.join(&rel).exists() {
                removed.push(rel);
            }
        }
        for rel in removed {
            index.remove_path(Path::new(&rel)).unwrap();
        }
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = Signature::now("Test", "test@example.com").unwrap();
        let parents: Vec<git2::Commit> = match repo.head().ok().and_then(|head| head.peel_to_commit().ok()) {
            Some(parent) => vec![parent],
            None => Vec::new(),
        };
        let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
        repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parent_refs)
            .unwrap()
    }

    fn finding_at(id: &str, file: &str, title: &str) -> NativeFinding {
        let mut finding = NativeFinding::new(
            "whitebox",
            "secret",
            title,
            "HIGH",
            "confirmed",
            "detalle",
            "remedio",
        );
        finding.id = id.to_string();
        finding.file = Some(file.to_string());
        finding
    }

    #[test]
    fn diff_entre_ramas_lista_cambios_y_cruza_hallazgos() {
        let dir = temp_repo("branches");
        let repo = git_repo(&dir);
        write_rel(&dir, "app/auth.py", "password = 'demo-1'\n");
        write_rel(&dir, "app/old.py", "print('hola')\n");
        let base = commit_all(&repo, &dir, "base");
        repo.branch("main", &repo.find_commit(base).unwrap(), true).unwrap();

        // Rama feature: modifica auth.py, añade nuevo.py y elimina old.py.
        repo.set_head("refs/heads/main").unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::new().force())).unwrap();
        let _main_oid = commit_all(&repo, &dir, "main base");
        repo.branch("feature", &repo.find_commit(base).unwrap(), true).unwrap();
        repo.set_head("refs/heads/feature").unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::new().force())).unwrap();
        write_rel(&dir, "app/auth.py", "password = os.environ['PASSWORD']\n");
        write_rel(&dir, "app/new.py", "print('nuevo')\n");
        fs::remove_file(dir.join("app/old.py")).unwrap();
        let _feature = commit_all(&repo, &dir, "fix auth");

        let findings = vec![
            finding_at("NAT-0001", "app/auth.py", "Secreto en auth"),
            finding_at("NAT-0002", "app/old.py", "Secreto en old"),
            finding_at("NAT-0003", "app/sin-cambio.py", "Otro"),
        ];
        let outcome = assess(
            &dir,
            &GitDiffOptions {
                base: Some("main".to_string()),
                head: Some("feature".to_string()),
            },
            &findings,
        )
        .expect("diff");
        let diff = outcome.diff.expect("diff presente");
        assert_eq!(diff.base_ref, "main");
        assert_eq!(diff.head_ref, "feature");
        assert_eq!(diff.added, 1);
        assert_eq!(diff.modified, 1);
        assert_eq!(diff.deleted, 1);
        assert_eq!(diff.renamed, 0);
        assert_eq!(diff.changed_files.len(), 3);
        let statuses: BTreeMap<&str, &str> = diff
            .changed_files
            .iter()
            .map(|file| (file.path.as_str(), file.status.as_str()))
            .collect();
        assert_eq!(statuses.get("app/auth.py"), Some(&"modified"));
        assert_eq!(statuses.get("app/new.py"), Some(&"added"));
        assert_eq!(statuses.get("app/old.py"), Some(&"deleted"));
        assert_eq!(diff.findings_in_changes.len(), 2);
        assert!(diff
            .findings_in_changes
            .iter()
            .any(|item| item.id == "NAT-0001" && item.change_status == "modified"));
        assert!(diff
            .findings_in_changes
            .iter()
            .any(|item| item.id == "NAT-0002" && item.change_status == "deleted"));
        assert!(!diff.findings_in_changes.iter().any(|item| item.id == "NAT-0003"));
        assert!(outcome.observations.iter().any(|line| line.contains("main..feature") && line.contains("3 archivo")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_por_defecto_usa_head_y_su_padre_y_maneja_errores() {
        let dir = temp_repo("default");
        let repo = git_repo(&dir);
        write_rel(&dir, "README.md", "# v1\n");
        let first = commit_all(&repo, &dir, "primer commit");
        // Primer commit: sin padre -> compara contra árbol vacío.
        let outcome = assess(&dir, &GitDiffOptions::default(), &[]).expect("diff inicial");
        let diff = outcome.diff.expect("diff");
        assert_eq!(diff.base_ref, "(vacío)");
        assert!(diff.base_commit.is_none());
        assert_eq!(diff.head_ref, "HEAD");
        assert_eq!(diff.added, 1);
        assert_eq!(diff.modified, 0);

        write_rel(&dir, "README.md", "# v2\n");
        write_rel(&dir, "docs/guia.md", "guia\n");
        let second = commit_all(&repo, &dir, "segundo commit");
        assert_ne!(first, second);
        let outcome = assess(&dir, &GitDiffOptions::default(), &[]).expect("diff default");
        let diff = outcome.diff.expect("diff");
        assert_eq!(diff.base_ref, "HEAD~1");
        assert_eq!(diff.base_commit.as_deref(), Some(first.to_string().as_str()));
        assert_eq!(diff.head_commit, second.to_string());
        assert_eq!(diff.modified, 1);
        assert_eq!(diff.added, 1);

        // Referencia inválida -> error explícito.
        let error = assess(
            &dir,
            &GitDiffOptions {
                base: Some("no-existe".to_string()),
                head: Some("HEAD".to_string()),
            },
            &[],
        )
        .unwrap_err();
        assert!(error.contains("no-existe"), "{error}");

        // Carpeta que no es repositorio -> outcome sin diff, sin error.
        let plain = temp_repo("plain");
        let outcome = assess(&plain, &GitDiffOptions::default(), &[]).expect("no git");
        assert!(outcome.diff.is_none());
        assert!(outcome.observations[0].contains("no es un repositorio Git"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&plain);
    }

    #[test]
    fn una_sola_base_compara_con_head_y_limita_listado() {
        let dir = temp_repo("base-only");
        let repo = git_repo(&dir);
        write_rel(&dir, "a.txt", "uno\n");
        let first = commit_all(&repo, &dir, "uno");
        write_rel(&dir, "a.txt", "dos\n");
        let second = commit_all(&repo, &dir, "dos");
        let outcome = assess(
            &dir,
            &GitDiffOptions {
                base: Some(first.to_string()),
                head: None,
            },
            &[],
        )
        .expect("diff");
        let diff = outcome.diff.expect("diff");
        assert_eq!(diff.head_ref, "HEAD");
        assert_eq!(diff.head_commit, second.to_string());
        assert_eq!(diff.modified, 1);
        assert!(!diff.truncated);
        let _ = fs::remove_dir_all(&dir);
    }
}
