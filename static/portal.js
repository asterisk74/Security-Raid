(() => {
  const menu = document.getElementById('portal-menu-button');
  const sidebar = document.getElementById('portal-sidebar');
  const scrim = document.getElementById('nav-scrim');
  if (!menu || !sidebar || !scrim) return;
  const toggle = (open) => {
    sidebar.classList.toggle('is-open', open);
    menu.setAttribute('aria-expanded', String(open));
    menu.setAttribute('aria-label', open ? 'Cerrar menú' : 'Abrir menú');
    scrim.hidden = !open;
  };
  menu.addEventListener('click', () => toggle(!sidebar.classList.contains('is-open')));
  scrim.addEventListener('click', () => toggle(false));
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') toggle(false); });
})();


// Confirmacion de eliminacion compatible con CSP.
document.addEventListener('submit', (event) => {
  const formulario = event.target;

  if (formulario.matches('form[data-confirm-delete]')) {
    if (!window.confirm('¿Eliminar este incidente y sus comentarios?')) {
      event.preventDefault();
    }
  }
});

// Ancho dinamico de las barras de estadisticas.
document.querySelectorAll('[data-bar-width]').forEach((barra) => {
  const valor = Number(barra.dataset.barWidth);

  if (Number.isFinite(valor)) {
    barra.style.width = Math.max(0, Math.min(100, valor)) + '%';
  }
});
