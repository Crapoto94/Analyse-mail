"""Analyse IA via l'API Ville (APM) : plus de cle Groq / NVIDIA propre a Analyse-mail."""
import io
import json

from conftest import login_as_default_admin


def _configure_apm(appmod):
    appmod.set_config('api_ville_url', 'https://api.exemple.local')
    appmod.set_config('api_ville_token', 'apm_live_test')


def test_ai_inactive_without_api_ville(app_module):
    assert not any(m['active'] for m in app_module.get_all_ai_models())


def test_ai_uses_only_apm_even_if_old_keys_remain(app_module):
    _configure_apm(app_module)
    app_module.set_config('groq_api_key', 'ancienne-cle')
    models = app_module.get_all_ai_models()
    assert [m['provider'] for m in models] == ['apm']
    assert models[0]['active'] and models[0]['is_default']


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_call_apm_chat_posts_to_ai_query_with_apm_key(app_module, monkeypatch):
    _configure_apm(app_module)
    seen = {}

    def fake_urlopen(req, timeout=None, context=None):
        seen['url'] = req.full_url
        seen['key'] = req.get_header('X-api-key')
        seen['body'] = json.loads(req.data.decode('utf-8'))
        return _Resp(json.dumps({'status': 'success', 'provider_label': 'Ollama', 'model': 'gemma', 'response': 'Analyse OK'}).encode('utf-8'))

    monkeypatch.setattr('urllib.request.urlopen', fake_urlopen)
    text, label, model = app_module.call_apm_chat('Bonjour')
    assert seen['url'] == 'https://api.exemple.local/api/v1/ai/query'
    assert seen['key'] == 'apm_live_test'
    assert seen['body']['prompt'] == 'Bonjour' and 'model' not in seen['body']
    assert (text, label, model) == ('Analyse OK', 'APM · Ollama', 'gemma')


def test_config_page_shows_apm_and_no_provider_keys(client, app_module):
    login_as_default_admin(client)
    html = client.get('/config').get_data(as_text=True)
    assert 'models-block-apm' in html
    assert 'groq_api_key' not in html and 'nvidia_api_key' not in html


def test_test_endpoint_accepts_apm_without_model(client, app_module, monkeypatch):
    login_as_default_admin(client)
    monkeypatch.setattr(app_module, 'call_apm_chat', lambda prompt, model=None, timeout=60: ('OK', 'APM · Groq', 'llama'))
    r = client.post('/api/test-ai-model', json={'provider': 'apm', 'model': ''})
    assert r.get_json()['success'] is True
