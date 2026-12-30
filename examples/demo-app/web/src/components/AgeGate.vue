<script setup>
import { computed, ref } from "vue";

const birthDate = ref("");
const guardianEmail = ref("");
const age = computed(() => calculateAge(birthDate.value));

function needsGuardian() {
  return age.value < 14;
}

function submit() {
  if (needsGuardian()) {
    requestParentalConsent({ guardian: guardianEmail.value, birth_date: birthDate.value });
  }
}
</script>

<template>
  <section>
    <input v-model="birthDate" type="date" aria-label="Fecha de nacimiento" />
    <input v-model="guardianEmail" type="email" placeholder="Email del adulto responsable" />
    <button @click="submit">Enviar</button>
  </section>
</template>
