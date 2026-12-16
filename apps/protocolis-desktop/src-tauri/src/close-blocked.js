(() => {
  if (document.getElementById('protocolis-close-blocked')) return;
  const status = document.createElement('div');
  status.id = 'protocolis-close-blocked';
  status.setAttribute('role', 'alert');
  status.textContent = 'Protocolis stayed open because saving could not be confirmed. Check the vault and try closing again.';
  Object.assign(status.style, {
    position: 'fixed', bottom: '16px', left: '16px', right: '16px', zIndex: '2147483647',
    padding: '12px 16px', border: '1px solid #a55d00', borderRadius: '6px',
    background: '#fff3d6', color: '#362100', font: '14px/1.4 system-ui, sans-serif'
  });
  (document.body || document.documentElement).appendChild(status);
})();
