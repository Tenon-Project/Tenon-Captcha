<template>
  <section class="adapter-config">
    <div class="config-header">
      <div>
        <h2>{{ title }}</h2>
      </div>
      <v-btn color="primary" variant="tonal" prepend-icon="mdi-content-save" :loading="saving" @click="save">保存</v-btn>
    </div>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact">{{ notice }}</v-alert>
    <label class="switch-row">
      <span>
        <strong>启用图形验证码</strong>
      </span>
      <v-switch v-model="form.enabled" color="primary" hide-details inset />
    </label>

    <div class="field-grid">
      <v-text-field
        v-model="form.challenge_ttl_seconds"
        label="有效期（秒）"
        type="number"
        min="30"
        max="900"
        variant="outlined"
        density="comfortable"
        hide-details="auto"
        required
      />
      <v-text-field
        v-model="form.code_length"
        label="验证码长度"
        type="number"
        min="4"
        max="8"
        variant="outlined"
        density="comfortable"
        hide-details="auto"
        required
      />
    </div>
  </section>
</template>

<script setup>
import { computed, inject, onMounted, reactive, ref } from 'vue'
import { resolvePluginApiBase } from '@tenon/plugin-ui'

const props = defineProps({
  pluginId: { type: String, default: 'captcha-traditional' },
  title: { type: String, default: '传统图形验证码配置' },
  apiBase: { type: String, default: '/api/plugins' }
})

// 宿主可能传 plugins 根或本插件根，统一归一化后再拼子路径，避免重复 pluginId。
const pluginApiBase = computed(() => resolvePluginApiBase(props.apiBase, props.pluginId))

const form = reactive({
  enabled: true,
  challenge_ttl_seconds: 300,
  code_length: 5
})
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
  const values = res.data?.values || {}
  form.enabled = values.enabled !== false
  form.challenge_ttl_seconds = Number(values.challenge_ttl_seconds || 300)
  form.code_length = Number(values.code_length || 5)
}

async function save() {
  saving.value = true
  try {
    await requireHttpClient().put(`${pluginApiBase.value}/config`, {
      values: {
        enabled: Boolean(form.enabled),
        challenge_ttl_seconds: Math.max(30, Math.min(900, Number(form.challenge_ttl_seconds || 300))),
        code_length: Math.max(4, Math.min(8, Number(form.code_length || 5))),
      }
    })
    notice.value = '配置已保存'
  } finally {
    saving.value = false
  }
}

onMounted(loadConfig)
</script>

<style scoped>
.adapter-config {
  display: grid;
  gap: 16px;
}

.config-header {
  align-items: flex-start;
  display: flex;
  gap: 16px;
  justify-content: space-between;
}

.config-header h2 {
  font-size: 20px;
  font-weight: 650;
  margin: 0;
}

.config-header p,
.switch-row small {
  color: rgba(var(--v-theme-on-surface), 0.64);
}

.switch-row {
  align-items: center;
  border: 1px solid rgba(var(--v-theme-on-surface), 0.14);
  border-radius: 8px;
  display: flex;
  justify-content: space-between;
  min-height: 76px;
  padding: 12px 16px;
}

.switch-row span {
  display: grid;
  gap: 4px;
}

.field-grid {
  display: grid;
  gap: 16px;
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

@media (max-width: 720px) {
  .field-grid {
    grid-template-columns: 1fr;
  }
}
</style>
