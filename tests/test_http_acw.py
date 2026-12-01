"""Bounded ACW negotiation using intercepted requests and synthetic credentials."""

import json
from pathlib import Path

import httpx
import pytest
from test_http_checkin import COOKIE, account, agent, bearer_session, checkin_status, password, runtime, user

from utils.http_checkin import _Failure, account_binding

ACW_HTML = (Path(__file__).parent / 'fixtures' / 'anyrouter_acw_challenge.html').read_text(encoding='utf-8')
ACW_VALUE = '699dbedad126579b6bc0ebb91eaae8d7af3548b5'


def acw_response(*, seed=True, **headers):
	response_headers = {'Content-Type': 'text/html; charset=utf-8', **headers}
	if seed:
		response_headers['Set-Cookie'] = 'cdn_sec_tc=synthetic-waf-seed; Path=/; Secure; HttpOnly'
	return httpx.Response(200, text=ACW_HTML, headers=response_headers)


async def request_public_status(runner, *, origin='https://anyrouter.top', method='GET', side_effect=False):
	runner._steps, runner._current, runner._on_progress = [], {}, None
	runner._stage('read_status')
	async with runner.client_factory(base_url=origin, proxy=None, follow_redirects=False) as client:
		return await runner._request(client, method, '/api/status', side_effect=side_effect)


async def test_public_status_negotiates_acw_without_login_or_account_credentials():
	def handler(request):
		assert request.method == 'GET' and request.url == 'https://anyrouter.top/api/status'
		assert 'authorization' not in request.headers and 'new-api-user' not in request.headers
		if len(requests) == 1:
			assert 'cookie' not in request.headers
			return acw_response()
		assert f'acw_sc__v2={ACW_VALUE}' in request.headers['cookie']
		assert 'cdn_sec_tc=synthetic-waf-seed' in request.headers['cookie']
		return httpx.Response(200, json={'success': True, 'data': {'turnstile_check': False}})

	runner, store, requests, _, clients = runtime(handler)
	payload = await request_public_status(runner)
	assert payload == {'success': True, 'data': {'turnstile_check': False}}
	assert len(requests) == 2 and clients[0].is_closed and not store.loads and not store.writes
	assert [step['stage'] for step in runner._steps] == ['read_status', 'acw_verification', 'read_status']
	assert [step['state'] for step in runner._steps[:2]] == ['verification_required', 'completed']
	assert runner._current['request_attempt'] == 2
	assert ACW_VALUE not in json.dumps(runner._steps)


@pytest.mark.parametrize(
	'mode,reason,outcome,attempts',
	[
		('limit', 'acw_challenge_limit', 'blocked', 3),
		('no-cookie-context', 'acw_cookie_context_missing', 'blocked', 1),
		('unknown-template', 'acw_challenge_unsupported', 'blocked', 1),
		('cloudflare', 'interactive_verification_required', 'blocked', 1),
		('rate-limit', 'rate_limited', 'rate_limited', 1),
		('other-origin', 'acw_challenge_unsupported', 'blocked', 1),
		('post', 'acw_challenge_requires_confirmation', 'uncertain', 1),
		('side-effect', 'acw_challenge_requires_confirmation', 'uncertain', 1),
	],
)
async def test_public_status_preserves_acw_limits_and_request_boundaries(mode, reason, outcome, attempts):
	def handler(request):
		if mode == 'cloudflare':
			return acw_response(**{'cf-mitigated': 'challenge'})
		if mode == 'rate-limit':
			return httpx.Response(429, text=ACW_HTML, headers={'Content-Type': 'text/html'})
		if mode == 'unknown-template':
			return httpx.Response(200, text=ACW_HTML.replace('function a0i()', 'function unknown()'))
		return acw_response(seed=mode != 'no-cookie-context')

	runner, store, requests, _, clients = runtime(handler)
	with pytest.raises(_Failure) as error:
		await request_public_status(
			runner,
			origin='https://agentrouter.org' if mode == 'other-origin' else 'https://anyrouter.top',
			method='POST' if mode == 'post' else 'GET',
			side_effect=mode == 'side-effect',
		)
	assert error.value.reason == reason and error.value.outcome == outcome
	assert len(requests) == attempts and clients[0].is_closed and not store.loads and not store.writes


@pytest.mark.parametrize('read_only', [False, True])
async def test_refresh_prepares_acw_in_same_client_before_rotating_session(read_only):
	status_attempts = 0

	def handler(request):
		nonlocal status_attempts
		assert request.url.host == 'anyrouter.top'
		if request.url.path == '/api/status':
			status_attempts += 1
			assert request.method == 'GET'
			assert 'authorization' not in request.headers
			assert 'new_api_refresh' not in request.headers.get('cookie', '')
			if status_attempts == 1:
				return acw_response()
			assert f'acw_sc__v2={ACW_VALUE}' in request.headers['cookie']
			return httpx.Response(200, json={'success': True, 'data': {}})
		if request.url.path == '/api/user/auth/refresh':
			assert request.method == 'POST' and status_attempts == 2
			assert 'authorization' not in request.headers
			assert 'new_api_refresh=fixture-refresh-original' in request.headers['cookie']
			assert f'acw_sc__v2={ACW_VALUE}' in request.headers['cookie']
			assert 'cdn_sec_tc=synthetic-waf-seed' in request.headers['cookie']
			return bearer_session(refresh='fixture-refresh-rotated')
		assert request.method == 'GET'
		assert request.headers['authorization'] == 'Bearer fixture.access.token'
		assert 'new_api_refresh' not in request.headers.get('cookie', '')
		if request.url.path == '/api/user/self':
			return user()
		assert request.url.path == '/api/user/checkin' and not read_only
		return checkin_status(True)

	runner, store, requests, _, _ = runtime(handler)
	credentials = account(cookies='new_api_refresh=fixture-refresh-original')
	result = await (runner.balance(credentials) if read_only else runner.execute(credentials))
	assert result['success'] is True
	assert result['reason'] == ('balance_refreshed' if read_only else 'already_checked_in')
	assert [(r.method, r.url.path) for r in requests] == [
		('GET', '/api/status'),
		('GET', '/api/status'),
		('POST', '/api/user/auth/refresh'),
		('GET', '/api/user/self'),
	] + ([] if read_only else [('GET', '/api/user/checkin')])
	assert len(store.writes) == 1
	assert {c['name']: c['value'] for c in store.writes[0][2]['cookies']} == {
		'new_api_refresh': 'fixture-refresh-rotated',
		'cdn_sec_tc': 'synthetic-waf-seed',
		'acw_sc__v2': ACW_VALUE,
	}
	for secret in (ACW_VALUE, 'fixture-refresh-original', 'fixture-refresh-rotated'):
		assert secret not in json.dumps(result)


@pytest.mark.parametrize(
	'mode,outcome,reason,attempts',
	[
		('challenge-limit', 'blocked', 'acw_challenge_limit', 3),
		('missing-context', 'blocked', 'acw_cookie_context_missing', 1),
		('status-rejected', 'failed', 'site_status_unavailable', 1),
		('unauthorized', 'needs_credentials', 'credentials_rejected', 1),
		('rate-limited', 'rate_limited', 'rate_limited', 1),
		('service-error', 'failed', 'service_unavailable', 1),
		('status-timeout', 'failed', 'network_error', 1),
	],
)
async def test_failed_refresh_preparation_never_posts_or_logs_in(mode, outcome, reason, attempts):
	def handler(request):
		assert request.method == 'GET' and request.url.path == '/api/status'
		if mode == 'status-timeout':
			raise httpx.ReadTimeout('fixture-status-timeout', request=request)
		if mode == 'status-rejected':
			return httpx.Response(200, json={'success': False})
		if mode in {'unauthorized', 'rate-limited', 'service-error'}:
			code = {'unauthorized': 401, 'rate-limited': 429, 'service-error': 503}[mode]
			return httpx.Response(code, json={'success': False})
		return acw_response(seed=mode != 'missing-context')

	runner, store, requests, _, _ = runtime(handler)
	credentials = password()
	store.saved[credentials['id'], account_binding(credentials, runner.config)] = {
		'api_user': '42',
		'cookies': [
			{
				'name': 'new_api_refresh',
				'value': 'fixture-refresh-original',
				'domain': 'anyrouter.top',
				'path': '/api/user/auth',
				'expires': None,
			}
		],
	}
	result = await runner.execute(credentials)
	assert result['outcome'] == outcome and result['reason'] == reason
	assert len(requests) == attempts and not store.writes


async def test_acw_on_refresh_after_preparation_still_stops_without_rotation_retry():
	def handler(request):
		if request.url.path == '/api/status':
			return httpx.Response(200, json={'success': True, 'data': {}})
		assert request.method == 'POST' and request.url.path == '/api/user/auth/refresh'
		return acw_response()

	runner, store, requests, _, _ = runtime(handler)
	result = await runner.balance(account(cookies='new_api_refresh=fixture-refresh-original'))
	assert result['outcome'] == 'uncertain' and result['reason'] == 'acw_challenge_requires_confirmation'
	assert len(requests) == 2 and not store.writes


async def test_password_login_negotiates_acw_and_persists_cookies_for_next_execution():
	login_attempts = 0

	def handler(request):
		nonlocal login_attempts
		if request.url.path == '/api/user/login':
			login_attempts += 1
			assert request.headers['x-requested-with'] == 'XMLHttpRequest'
			assert 'Chrome/' in request.headers['user-agent']
			if login_attempts == 1:
				assert 'cookie' not in request.headers
				return acw_response()
			assert f'acw_sc__v2={ACW_VALUE}' in request.headers['cookie']
			assert 'cdn_sec_tc=synthetic-waf-seed' in request.headers['cookie']
			return httpx.Response(
				200,
				json={'success': True, 'data': {'id': 42}},
				headers={'Set-Cookie': 'session=synthetic-fresh-session; Path=/; Secure; HttpOnly'},
			)
		assert 'session=synthetic-fresh-session' in request.headers['cookie']
		return user() if request.method == 'GET' else httpx.Response(200, json={'success': True})

	runner, store, requests, _, _ = runtime(handler)
	events: list[dict] = []
	result = await runner.execute(password(), on_progress=events.append)
	assert result['success'] is True and login_attempts == 2
	assert [request.url.path for request in requests] == [
		'/api/user/login',
		'/api/user/login',
		'/api/user/self',
		'/api/user/checkin',
		'/api/user/self',
	]
	assert any(event['stage'] == 'acw_verification' for event in events)
	assert [step['state'] for step in result['steps'] if step['stage'] == 'password_login'] == [
		'verification_required',
		'completed',
	]
	assert not any(step['state'] == 'failed' for step in result['steps'])
	assert any(step.get('request_attempt') == 2 for step in result['steps'])
	assert {cookie['name'] for cookie in store.writes[0][2]['cookies']} >= {'session', 'acw_sc__v2', 'cdn_sec_tc'}
	assert (await runner.execute(password()))['success'] is True
	assert login_attempts == 2 and len(requests) == 8
	for value in ('private-password', 'synthetic-fresh-session', ACW_VALUE, 'synthetic-waf-seed'):
		assert value not in json.dumps([result, events])


async def test_cookie_auth_refreshes_acw_on_read_without_repeating_checkin():
	reads = 0

	def handler(request):
		nonlocal reads
		if request.method == 'GET':
			reads += 1
			if reads == 1:
				return acw_response()
		assert request.headers['cookie'].count('acw_sc__v2=') == 1
		assert f'acw_sc__v2={ACW_VALUE}' in request.headers['cookie']
		return user() if request.method == 'GET' else httpx.Response(200, json={'success': True})

	runner, store, requests, _, _ = runtime(handler)
	result = await runner.execute(account(cookies=COOKIE + '; acw_sc__v2=old-waf'))
	assert result['success'] is True and len(store.writes) == 1
	assert [request.method for request in requests] == ['GET', 'GET', 'POST', 'GET']


async def test_wrong_password_after_acw_is_still_a_login_failure():
	attempts = 0

	def handler(request):
		nonlocal attempts
		attempts += 1
		if attempts == 1:
			return acw_response()
		return httpx.Response(401, json={'success': False, 'message': 'incorrect password'})

	runner, store, requests, _, _ = runtime(handler)
	result = await runner.execute(password())
	assert result['success'] is False and result['reason'] == 'credentials_rejected'
	assert [step['state'] for step in result['steps'] if step['stage'] == 'password_login'] == [
		'verification_required',
		'failed',
	]
	assert len(requests) == 2 and not store.writes


async def test_acw_challenge_has_three_request_limit_and_never_saves_failed_session():
	runner, store, requests, _, _ = runtime(lambda request: acw_response())
	result = await runner.execute(password())
	assert result['reason'] == 'acw_challenge_limit' and result['outcome'] == 'blocked'
	assert len(requests) == 3 and not store.writes
	assert all(request.url.path == '/api/user/login' for request in requests)
	assert result['diagnostic']['request_attempt'] == 3
	assert result['diagnostic']['max_attempts'] == 3


@pytest.mark.parametrize('mode', ['unknown-template', 'no-cookie-context', 'wrong-cookie-domain', 'additional-script'])
async def test_unsupported_acw_challenge_never_resends_password(mode):
	def handler(request):
		response = acw_response(seed=mode != 'no-cookie-context')
		if mode == 'unknown-template':
			return httpx.Response(
				200, text=ACW_HTML.replace('function a0i()', 'function unknown()'), headers=response.headers
			)
		if mode == 'additional-script':
			return httpx.Response(200, text=ACW_HTML + '<script>fetch("/business")</script>', headers=response.headers)
		if mode == 'wrong-cookie-domain':
			response.headers['Set-Cookie'] = 'cdn_sec_tc=synthetic-waf-seed; Domain=unrelated.test; Path=/'
		return response

	runner, store, requests, _, _ = runtime(handler)
	result = await runner.execute(password())
	assert result['reason'] == (
		'acw_cookie_context_missing'
		if mode in {'no-cookie-context', 'wrong-cookie-domain'}
		else 'acw_challenge_unsupported'
	)
	assert len(requests) == 1 and not store.writes


@pytest.mark.parametrize(
	'code,headers,reason',
	[
		(200, {'cf-mitigated': 'challenge'}, 'interactive_verification_required'),
		(429, {'Retry-After': '60'}, 'rate_limited'),
		(503, {}, 'request_result_unknown'),
		(302, {'Location': 'https://unrelated.test/'}, 'response_redirected'),
	],
)
async def test_acw_markers_do_not_override_cf_rate_limits_service_errors_or_redirects(code, headers, reason):
	runner, store, requests, _, _ = runtime(
		lambda request: httpx.Response(
			code,
			text=ACW_HTML,
			headers={'Content-Type': 'text/html', 'Set-Cookie': 'cdn_sec_tc=synthetic; Path=/', **headers},
		)
	)
	result = await runner.execute(password())
	assert result['reason'] == reason
	assert len(requests) == 1 and not store.writes


@pytest.mark.parametrize('credentials', [account(), agent()])
async def test_side_effecting_requests_returning_acw_are_uncertain_and_never_repeated(credentials):
	def handler(request):
		if credentials['provider'] == 'agentrouter' or request.method == 'POST':
			if credentials['provider'] == 'agentrouter':
				assert request.method == 'POST' and request.url.path == '/api/user/login'
				assert request.url.query == b'turnstile='
				assert 'authorization' not in request.headers and 'cookie' not in request.headers
			return acw_response()
		return user()

	runner, store, requests, _, _ = runtime(handler)
	result = await runner.execute(credentials)
	assert result['outcome'] == 'uncertain'
	assert result['reason'] == 'acw_challenge_requires_confirmation'
	assert len(requests) == (1 if credentials['provider'] == 'agentrouter' else 2)
	assert not store.writes
	if credentials['provider'] == 'agentrouter':
		assert not store.loads
		assert all(step['stage'] != 'acw_verification' for step in result['steps'])


@pytest.mark.parametrize(
	'headers,body,reason',
	[
		({'Content-Type': 'text/html'}, '<html>Login page</html>', 'html_response_received'),
		({'cf-mitigated': 'challenge'}, '<html>Verify access</html>', 'interactive_verification_required'),
	],
)
async def test_agent_html_and_cloudflare_pause_without_retry_or_session_persistence(headers, body, reason):
	runner, store, requests, _, clients = runtime(lambda request: httpx.Response(200, text=body, headers=headers))
	result = await runner.execute(agent(api_user=''))
	assert result['success'] is False and result['outcome'] == 'blocked' and result['reason'] == reason
	assert len(requests) == 1
	assert requests[0].method == 'POST' and requests[0].url.path == '/api/user/login'
	assert requests[0].url.query == b'turnstile='
	assert 'authorization' not in requests[0].headers and 'cookie' not in requests[0].headers
	assert not store.loads and not store.writes
	assert clients[0].is_closed


async def test_network_failure_after_acw_is_not_retried_again():
	attempts = 0

	def handler(request):
		nonlocal attempts
		attempts += 1
		if attempts == 1:
			return acw_response()
		raise httpx.ReadTimeout('private-password', request=request)

	runner, store, requests, _, _ = runtime(handler)
	result = await runner.execute(password())
	assert result['reason'] == 'request_result_unknown' and result['outcome'] == 'uncertain'
	assert len(requests) == 2 and not store.writes
	assert 'private-password' not in json.dumps(result)


async def test_post_checkin_read_can_negotiate_acw_without_repeating_the_write():
	reads = 0

	def handler(request):
		nonlocal reads
		if request.method == 'POST':
			return httpx.Response(200, json={'success': True})
		reads += 1
		return acw_response() if reads == 2 else user()

	runner, store, requests, _, _ = runtime(handler)
	assert (await runner.execute(account()))['success'] is True
	assert [request.method for request in requests] == ['GET', 'POST', 'GET', 'GET']
	assert len(store.writes) == 1
