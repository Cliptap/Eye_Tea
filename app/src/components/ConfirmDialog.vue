<script setup>
import Icon from "./Icon.vue";

defineProps({
  open: { type: Boolean, default: false },
  title: { type: String, default: "" },
  message: { type: String, default: "" },
  confirmLabel: { type: String, default: "Confirmar" },
  cancelLabel: { type: String, default: "Cancelar" },
  danger: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
});

const emit = defineEmits(["confirm", "cancel"]);
</script>

<template>
  <div v-if="open" class="modal-overlay" @mousedown.self="!busy && emit('cancel')">
    <div class="modal confirm-modal" role="alertdialog" aria-modal="true" :aria-label="title">
      <div class="confirm-icon" :class="{ danger }">
        <Icon :name="danger ? 'alert' : 'info'" :size="22" />
      </div>
      <h3>{{ title }}</h3>
      <p>{{ message }}</p>
      <div class="confirm-actions">
        <button type="button" class="btn btn-secondary" :disabled="busy" @click="emit('cancel')">
          {{ cancelLabel }}
        </button>
        <button
          type="button"
          class="btn"
          :class="danger ? 'btn-danger' : 'btn-primary'"
          :disabled="busy"
          @click="emit('confirm')"
        >
          {{ busy ? "Procesando…" : confirmLabel }}
        </button>
      </div>
    </div>
  </div>
</template>
