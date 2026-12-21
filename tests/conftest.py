"""Configuração compartilhada de pytest para a suíte FibraPlus NOC."""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _desativar_auth_padrao_em_testes_legados(monkeypatch: pytest.MonkeyPatch):
    """Mantém testes unitários legados de rotas do painel independentes de login.

    Os testes dedicados de autenticação e RBAC (``tests/test_auth_rbac_e_ftth.py``)
    habilitam explicitamente ``NOC_AUTH_ENABLED=true`` para validar 401/403/200.
    """
    monkeypatch.setenv("NOC_AUTH_ENABLED", "false")
