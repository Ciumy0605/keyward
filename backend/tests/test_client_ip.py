"""Da quale voce di X-Forwarded-For esce l'indirizzo del client.

Non è un dettaglio di formattazione: la stessa funzione decide cosa finisce
nella colonna `ip` di ogni riga di audit e contro chi vengono contati i rate
limit. Leggere la voce sbagliata significa, nell'ordine, un registro di audit
che il chiamante si scrive da solo e un rate limit aggirabile cambiando un
header a ogni richiesta.
"""
import pytest

from app.audit import client_ip
from app.config import get_settings
from app.deps import rate_limit_key

from .conftest import invite_and_activate


class FakeClient:
    def __init__(self, host):
        self.host = host


class FakeRequest:
    """Il minimo che client_ip tocca: gli header e l'indirizzo del socket."""

    def __init__(self, xff=None, peer="169.254.129.3"):
        self.headers = {} if xff is None else {"x-forwarded-for": xff}
        self.client = FakeClient(peer) if peer else None


@pytest.fixture()
def hops(monkeypatch):
    """Imposta TRUSTED_PROXY_HOPS. get_settings è lru_cache'd: va svuotata
    prima e dopo, o il valore resta appiccicato agli altri test."""

    def _set(n):
        monkeypatch.setenv("TRUSTED_PROXY_HOPS", str(n))
        get_settings.cache_clear()

    get_settings.cache_clear()
    yield _set
    monkeypatch.delenv("TRUSTED_PROXY_HOPS", raising=False)
    get_settings.cache_clear()


def test_senza_header_usa_il_socket(hops):
    hops(1)
    assert client_ip(FakeRequest(xff=None, peer="169.254.129.3")) == "169.254.129.3"


def test_un_hop_prende_ultima_voce(hops):
    hops(1)
    assert client_ip(FakeRequest("203.0.113.7")) == "203.0.113.7"


def test_voce_iniziale_falsificata_viene_ignorata(hops):
    """Il caso che rendeva il registro di audit dettabile dall'attaccante: il
    client manda il proprio X-Forwarded-For, il proxy ACCODA quello vero."""
    hops(1)
    req = FakeRequest("8.8.8.8, 203.0.113.7")
    assert client_ip(req) == "203.0.113.7"
    assert client_ip(req) != "8.8.8.8"


def test_catena_lunga_falsificata(hops):
    hops(1)
    spoof = "1.1.1.1, 2.2.2.2, 3.3.3.3, 203.0.113.7"
    assert client_ip(FakeRequest(spoof)) == "203.0.113.7"


def test_porta_ipv4_rimossa(hops):
    hops(1)
    assert client_ip(FakeRequest("8.8.8.8, 203.0.113.7:51325")) == "203.0.113.7"


def test_ipv6_nudo_resta_intero(hops):
    hops(1)
    assert client_ip(FakeRequest("2001:db8::1")) == "2001:db8::1"


def test_ipv6_fra_parentesi_perde_la_porta(hops):
    hops(1)
    assert client_ip(FakeRequest("[2001:db8::1]:51325")) == "[2001:db8::1]"


def test_due_hop_prende_la_penultima(hops):
    """Con un gateway davanti a SWA la coda è <client>, <gateway>."""
    hops(2)
    assert client_ip(FakeRequest("8.8.8.8, 203.0.113.7, 20.50.1.9")) == "203.0.113.7"


def test_catena_piu_corta_del_previsto_ricade_sul_socket(hops):
    """Richiesta che non è passata dalla catena attesa: l'header non è
    attendibile e si usa il socket, che nessuno può falsificare."""
    hops(2)
    assert client_ip(FakeRequest("8.8.8.8", peer="10.0.0.4")) == "10.0.0.4"


def test_voci_vuote_ignorate(hops):
    hops(1)
    assert client_ip(FakeRequest("8.8.8.8, , 203.0.113.7,")) == "203.0.113.7"


def test_request_assente(hops):
    hops(1)
    assert client_ip(None) == ""


def test_il_rate_limit_usa_lo_stesso_indirizzo(hops):
    """Il punto del fix: due client dietro lo stesso proxy devono finire in due
    secchi diversi, e uno che falsifica l'header non deve poterne cambiare."""
    hops(1)
    uno = FakeRequest("203.0.113.7", peer="169.254.129.3")
    due = FakeRequest("203.0.113.8", peer="169.254.129.3")
    assert rate_limit_key(uno) != rate_limit_key(due)

    furbo_a = FakeRequest("9.9.9.9, 203.0.113.7", peer="169.254.129.3")
    furbo_b = FakeRequest("7.7.7.7, 203.0.113.7", peer="169.254.129.3")
    assert rate_limit_key(furbo_a) == rate_limit_key(furbo_b) == "203.0.113.7"


# --- endpoint diagnostico ------------------------------------------------

def test_forwarded_endpoint_riservato_agli_admin(superadmin, db_reset):
    """La diagnostica descrive la topologia interna: admin soltanto, e deve
    mostrare la catena grezza accanto all'indirizzo risolto, altrimenti non
    serve a tarare TRUSTED_PROXY_HOPS."""
    resp = superadmin.client.get(
        "/api/audit/forwarded",
        headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.7:51325"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["chain"] == ["8.8.8.8", "203.0.113.7:51325"]
    assert body["chain_length"] == 2
    assert body["resolved_client_ip"] == "203.0.113.7"
    assert body["trusted_proxy_hops"] == 1


def test_forwarded_endpoint_negato_ai_non_admin(superadmin, outbox):
    tecnico = invite_and_activate(superadmin, outbox, "fwd-tech@vault.example.com")
    resp = tecnico.client.get("/api/audit/forwarded")
    assert resp.status_code == 403
