-- Limpieza de facturación (ejemplo deliberadamente riesgoso).
DELETE FROM invoices WHERE created_at < NOW() - INTERVAL '90 days';
