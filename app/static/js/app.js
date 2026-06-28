document.addEventListener('alpine:init', () => {
  Alpine.store('theme', {
    current: localStorage.getItem('owasp-lab-theme') || 'cyberdark',
    toggle() {
      this.current = this.current === 'cyberdark' ? 'cyberlight' : 'cyberdark';
      document.documentElement.dataset.theme = this.current;
      document.documentElement.classList.toggle('dark', this.current === 'cyberdark');
      localStorage.setItem('owasp-lab-theme', this.current);
      window.showLabToast(`Switched to ${this.current === 'cyberdark' ? 'dark' : 'light'} theme`, 'success');
    }
  });
});

function refreshIcons(root = document) {
  if (window.lucide) window.lucide.createIcons({ attrs: { 'stroke-width': 1.8 } });
}

window.showLabToast = function (message, tone = 'success') {
  const region = document.getElementById('toast-region');
  if (!region) return;
  const toast = document.createElement('div');
  toast.className = `lab-toast toast-${tone}`;
  toast.setAttribute('role', 'status');
  toast.innerHTML = `<i data-lucide="${tone === 'success' ? 'circle-check' : tone === 'warning' ? 'triangle-alert' : 'circle-x'}" class="size-4"></i><p></p><button aria-label="Dismiss notification"><i data-lucide="x" class="size-3.5"></i></button>`;
  toast.querySelector('p').textContent = message;
  toast.querySelector('button').addEventListener('click', () => toast.remove());
  region.appendChild(toast);
  refreshIcons(toast);
  window.setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(8px)';
    window.setTimeout(() => toast.remove(), 220);
  }, 3500);
};

async function copyText(value, button) {
  try {
    await navigator.clipboard.writeText(value);
  } catch (_error) {
    const area = document.createElement('textarea');
    area.value = value;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
  }
  const label = button.querySelector('span');
  if (label) {
    const previous = label.textContent;
    label.textContent = 'Copied';
    window.setTimeout(() => { label.textContent = previous; }, 1200);
  }
  window.showLabToast('Copied to clipboard', 'success');
}

function selectModuleTab(tabName, triggerRequest = true) {
  const tabs = [...document.querySelectorAll('.module-tab')];
  const selected = tabs.find((tab) => tab.dataset.tab === tabName);
  if (!selected) return;
  tabs.forEach((tab) => {
    const active = tab === selected;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  if (triggerRequest) selected.click();
}

function updateDifficultyUrls(level) {
  document.querySelectorAll('.module-tab[hx-get]').forEach((tab) => {
    const url = new URL(tab.getAttribute('hx-get'), window.location.origin);
    url.searchParams.set('difficulty', level);
    tab.setAttribute('hx-get', `${url.pathname}${url.search}`);
  });
}

document.addEventListener('click', (event) => {
  const copyButton = event.target.closest('[data-copy]');
  if (copyButton) {
    event.preventDefault();
    copyText(copyButton.dataset.copy, copyButton);
    return;
  }

  const payloadButton = event.target.closest('[data-fill-input]');
  if (payloadButton) {
    const input = payloadButton.closest('form')?.querySelector('[name="lab_input"]');
    if (input) {
      input.value = payloadButton.dataset.fillInput;
      input.focus();
    }
    return;
  }

  const tab = event.target.closest('.module-tab');
  if (tab) selectModuleTab(tab.dataset.tab, false);

  const openTab = event.target.closest('[data-open-tab]');
  if (openTab) {
    event.preventDefault();
    selectModuleTab(openTab.dataset.openTab, true);
  }

  const difficulty = event.target.closest('[data-difficulty]');
  if (difficulty) {
    updateDifficultyUrls(difficulty.dataset.difficulty);
    document.querySelectorAll('[data-difficulty]').forEach((button) => {
      const active = button === difficulty;
      button.classList.toggle('active', active);
      button.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    selectModuleTab('practice', false);
  }
});

document.addEventListener('DOMContentLoaded', () => refreshIcons());

document.body.addEventListener('htmx:afterSwap', (event) => refreshIcons(event.detail.target));
document.body.addEventListener('showToast', (event) => {
  const detail = event.detail || {};
  window.showLabToast(detail.message || 'Action completed', detail.tone || 'success');
});
document.body.addEventListener('modeChanged', (event) => {
  const mode = event.detail?.mode || 'vulnerable';
  document.querySelectorAll('.mode-toggle button[name="mode"]').forEach((button) => {
    const active = button.value === mode;
    button.classList.toggle('active', active);
    button.classList.toggle('vulnerable', active && mode === 'vulnerable');
    button.classList.toggle('secure', active && mode === 'secure');
    button.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  const activePractice = document.querySelector('.module-tab.active[data-tab="practice"]');
  if (activePractice) activePractice.click();
});
document.body.addEventListener('labReset', () => {
  window.setTimeout(() => window.location.reload(), 1100);
});
