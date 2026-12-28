"use strict";

/* Aplica tema claro/escuro e paleta salvos antes do primeiro paint (evita flash e dispensa script inline sob CSP). */
(function () {
  try {
    var saved = localStorage.getItem("noc_theme");
    if (saved === "dark" || saved === "light") {
      document.documentElement.setAttribute("data-theme", saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      document.documentElement.setAttribute("data-theme", "dark");
    }
    var pal = localStorage.getItem("noc_palette");
    var validas = ["azul", "verde", "vermelho", "ambar", "roxo", "grafite"];
    if (pal && validas.indexOf(pal) !== -1) {
      document.documentElement.setAttribute("data-palette", pal);
    }
  } catch (_) {
    // Ignora restrições de storage
  }
})();
