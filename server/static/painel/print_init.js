"use strict";

/* Controle de impressão / PDF do relatório de plantão (compatível com CSP sem script inline). */
(function () {
  function init() {
    var btn = document.getElementById("btn-print-report");
    if (btn) {
      btn.addEventListener("click", function () {
        window.print();
      });
    }
    if (document.body && document.body.dataset.autoPrint === "1") {
      setTimeout(function () {
        window.print();
      }, 250);
    }
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
