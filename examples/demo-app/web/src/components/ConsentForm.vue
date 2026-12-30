<script setup>
import { ref } from "vue";

const consent = ref(false);
const policyVersion = "2.1";
const privacyPolicy = "/privacidad";

function accept() {
  submitConsent({
    consent: consent.value,
    privacy_policy: privacyPolicy,
    policy_version: policyVersion,
  });
}
</script>

<template>
  <form @submit.prevent="accept">
    <label><input v-model="consent" type="checkbox" /> Acepto la política de privacidad</label>
    <button type="submit">Continuar</button>
  </form>
</template>
