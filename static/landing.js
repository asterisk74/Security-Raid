'use strict';

// Solo comportamiento de presentación. El inicio de sesión sucede en /login (Flask).
const menuButton = document.querySelector('.menu-toggle');
const mainNavigation = document.getElementById('main-nav');

if (menuButton && mainNavigation) {
  function closeMenu() {
    menuButton.setAttribute('aria-expanded', 'false');
    menuButton.setAttribute('aria-label', 'Abrir menú');
    document.body.classList.remove('menu-open');
  }

  menuButton.addEventListener('click', () => {
    const isOpen = menuButton.getAttribute('aria-expanded') === 'true';
    menuButton.setAttribute('aria-expanded', String(!isOpen));
    menuButton.setAttribute('aria-label', isOpen ? 'Abrir menú' : 'Cerrar menú');
    document.body.classList.toggle('menu-open', !isOpen);
  });

  mainNavigation.querySelectorAll('a').forEach((link) => {
    link.addEventListener('click', closeMenu);
  });

  window.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeMenu();
  });

  window.matchMedia('(min-width: 961px)').addEventListener('change', (event) => {
    if (event.matches) closeMenu();
  });
}

const yearElement = document.getElementById('current-year');
if (yearElement) yearElement.textContent = String(new Date().getFullYear());
