import { onMounted, ref } from 'vue'

const key = 'lquic:basics:v1'
const completed = ref<string[]>([])
export function useProgress() {
  onMounted(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(key) || '[]')
      if (Array.isArray(saved)) completed.value = saved
    } catch { /* Storage may be unavailable in private browsing. */ }
  })
  function toggle(id: string) {
    completed.value = completed.value.includes(id)
      ? completed.value.filter(x => x !== id)
      : [...completed.value, id]
    try { localStorage.setItem(key, JSON.stringify(completed.value)) } catch { /* session only */ }
  }
  return { completed, toggle }
}
