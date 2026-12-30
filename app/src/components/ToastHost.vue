<script setup>
import Icon from "./Icon.vue";
import { actions, state } from "../store.js";

const icons = {
  success: "check-circle",
  error: "x-circle",
  warning: "alert",
  info: "info",
};
</script>

<template>
  <div class="toast-host" aria-live="polite">
    <TransitionGroup name="toast">
      <div v-for="toast in state.toasts" :key="toast.id" class="toast" :class="`toast-${toast.kind}`">
        <Icon :name="icons[toast.kind] || 'info'" :size="18" />
        <div class="toast-body">
          <strong v-if="toast.title">{{ toast.title }}</strong>
          <span v-if="toast.message">{{ toast.message }}</span>
        </div>
        <button type="button" class="icon-btn tiny" aria-label="Cerrar notificación" @click="actions.dismissToast(toast.id)">
          <Icon name="x" :size="14" />
        </button>
      </div>
    </TransitionGroup>
  </div>
</template>
