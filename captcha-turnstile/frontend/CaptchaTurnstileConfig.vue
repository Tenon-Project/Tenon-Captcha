<template>
  <section class="adapter-config">
    <div class="config-header">
      <div>
        <h2>{{ title }}</h2>
      </div>
      <v-btn color="primary" variant="tonal" prepend-icon="mdi-content-save" :loading="saving" @click="save">保存</v-btn>
    </div>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact">{{ notice }}</v-alert>
    <div class="settings-grid">
      <label class="switch-row">
        <span><strong>启用 Turnstile</strong></span>
        <v-switch v-model="form.enabled" color="primary" hide-details inset />
      </label>
      <v-text-field v-model="form.site_key" label="Site Key" variant="outlined" density="comfortable" hide-details="auto" required />
      <v-text-field v-model="form.secret_key" label="Secret Key" type="password" variant="outlined" density="comfortable" hide-details="auto" required />
      <v-select v-model="form.theme" :items="['auto', 'light', 'dark']" label="主题" variant="outlined" density="comfortable" hide-details="auto" />
      <v-select v-model="form.size" :items="['normal', 'compact', 'flexible']" label="尺寸" variant="outlined" density="comfortable" hide-details="auto" />
    </div>
  </section>
</template>

<script setup>
import { computed, inject, onMounted, reactive, ref } from 'vue'
import { resolvePluginApiBase } from '@tenon/plugin-ui'

const props = defineProps({
  pluginId: { type: String, default: 'captcha-turnstile' },
  title: { type: String, default: 'Cloudflare Turnstile 配置' },
  apiBase: { type: String, default: '/api/plugins' }
})

// 宿主可能传 plugins 根或本插件根，统一归一化后再拼子路径，避免重复 pluginId。
const pluginApiBase = computed(() => resolvePluginApiBase(props.apiBase, props.pluginId))

const form = reactive({ enabled: false, site_key: '', secret_key: '', theme: 'auto', size: 'normal' })
const saving = ref(false)
const notice = ref('')
const httpClient = inject('httpClient', null)

function requireHttpClient() {
  if (!httpClient || typeof httpClient.get !== 'function' || typeof httpClient.put !== 'function') {
    throw new Error('插件 HTTP 客户端未注入')
  }
  return httpClient
}

async function loadConfig() {
  const res = await requireHttpClient().get(`${pluginApiBase.value}/config`)
  Object.assign(form, { ...form, ...(res.data?.values || {}) })
}

async function save() {
  saving.value = true
  try {
    await requireHttpClient().put(`${pluginApiBase.value}/config`, { values: { ...form } })
    notice.value = '配置已保存'
  } finally {
    saving.value = false
  }
}

onMounted(loadConfig)
</script>

<style scoped>
.adapter-config { display: grid; gap: 16px; }
.config-header { align-items: flex-start; display: flex; gap: 16px; justify-content: space-between; }
.config-header h2 { font-size: 20px; font-weight: 650; margin: 0; }
.config-header p, .switch-row small { color: rgba(var(--v-theme-on-surface), 0.64); }
.settings-grid { display: grid; gap: 16px; grid-template-columns: repeat(2, minmax(0, 1fr)); }
.switch-row { align-items: center; border: 1px solid rgba(var(--v-theme-on-surface), 0.14); border-radius: 8px; display: flex; justify-content: space-between; min-height: 76px; padding: 12px 16px; }
.switch-row span { display: grid; gap: 4px; }
@media (max-width: 720px) { .settings-grid { grid-template-columns: 1fr; } .config-header { flex-direction: column; } }
</style>
