#!/usr/bin/env python3
"""
AnyRouter.top 自动签到脚本
"""

import asyncio
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import httpx
from dotenv import load_dotenv
from playwright.async_api import async_playwright

from utils.config import AccountConfig, AppConfig, load_accounts_config
from utils.notify import notify

load_dotenv()

BALANCE_HASH_FILE = 'balance_hash.txt'


def load_balance_hash():
	"""加载余额hash"""
	try:
		if os.path.exists(BALANCE_HASH_FILE):
			with open(BALANCE_HASH_FILE, 'r', encoding='utf-8') as f:
				return f.read().strip()
	except Exception:  # nosec B110
		pass
	return None


def save_balance_hash(balance_hash):
	"""保存余额hash"""
	try:
		with open(BALANCE_HASH_FILE, 'w', encoding='utf-8') as f:
			f.write(balance_hash)
	except Exception as e:
		print(f'Warning: Failed to save balance hash: {e}')


def generate_balance_hash(balances):
	"""生成余额数据的hash"""
	# 将包含 quota 和 used 的结构转换为简单的 quota 值用于 hash 计算
	simple_balances = {k: v['quota'] for k, v in balances.items()} if balances else {}
	balance_json = json.dumps(simple_balances, sort_keys=True, separators=(',', ':'))
	return hashlib.sha256(balance_json.encode('utf-8')).hexdigest()[:16]


def parse_cookies(cookies_data):
	"""解析 cookies 数据"""
	if isinstance(cookies_data, dict):
		return cookies_data

	if isinstance(cookies_data, str):
		cookies_dict = {}
		for cookie in cookies_data.split(';'):
			if '=' in cookie:
				key, value = cookie.strip().split('=', 1)
				cookies_dict[key] = value
		return cookies_dict
	return {}


async def get_waf_cookies_with_playwright(account_name: str, login_url: str, required_cookies: list[str]):
	"""使用 Playwright 获取 WAF cookies，避免等待 networkidle。"""
	print(f'[PROCESSING] {account_name}: Starting browser to get WAF cookies...')
	async with async_playwright() as p:
		import tempfile
		with tempfile.TemporaryDirectory() as temp_dir:
			context = await p.chromium.launch_persistent_context(
				user_data_dir=temp_dir, headless=True,
				user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
				viewport={'width': 1920, 'height': 1080},
				args=['--disable-blink-features=AutomationControlled', '--disable-dev-shm-usage', '--disable-web-security', '--disable-features=VizDisplayCompositor', '--no-sandbox'],
			)
			try:
				page = await context.new_page()
				for attempt in range(1, 4):
					try:
						print(f'[PROCESSING] {account_name}: Loading login page (attempt {attempt}/3)...')
						await page.goto(login_url, wait_until='domcontentloaded', timeout=60000)
					except Exception as navigation_error:
						print(f'[WARNING] {account_name}: Navigation attempt {attempt} incomplete: {type(navigation_error).__name__}')
					try:
						await page.wait_for_load_state('domcontentloaded', timeout=10000)
					except Exception:
						pass
					waf_cookies = {}
					for _ in range(10):
						cookies = await context.cookies()
						waf_cookies = {c.get('name'): c.get('value') for c in cookies if c.get('name') in required_cookies and c.get('value') is not None}
						if all(name in waf_cookies for name in required_cookies):
							print(f'[SUCCESS] {account_name}: Successfully got all WAF cookies')
							return waf_cookies
						await page.wait_for_timeout(1000)
					missing = [name for name in required_cookies if name not in waf_cookies]
					print(f'[WARNING] {account_name}: WAF cookies missing after attempt {attempt}: {missing}')
					if attempt < 3:
						await page.wait_for_timeout(2000 * attempt)
				print(f'[FAILED] {account_name}: Unable to obtain required WAF cookies after 3 attempts')
				return None
			finally:
				await context.close()


def refresh_access_token(client, account_name: str, provider_config, headers: dict) -> bool:
	"""使用 refresh Cookie 换取短期 Bearer access token。"""
	if not provider_config.auth_refresh_path:
		return False

	# Avoid Cookies.get(name): httpx raises CookieConflict when the jar contains
	# same-name cookies scoped to different domains/paths.
	refresh_cookie_values = [
		cookie.value for cookie in client.cookies.jar
		if cookie.name == 'new_api_refresh'
	]
	if not refresh_cookie_values:
		print(f'[FAILED] {account_name}: Missing new_api_refresh cookie; update ANYROUTER_ACCOUNTS')
		return False

	refresh_url = f'{provider_config.domain}{provider_config.auth_refresh_path}'
	try:
		# Match the refresh request captured from the logged-in browser.
		refresh_headers = {
			'User-Agent': headers.get('User-Agent', ''),
			'Accept': 'application/json, text/plain, */*',
			'Accept-Language': 'zh-CN,zh;q=0.9',
			'Cache-Control': 'no-cache, no-store',
			'Pragma': 'no-cache',
			'Origin': provider_config.domain,
			'Referer': f'{provider_config.domain}/profile',
			'Priority': 'u=1, i',
			'Sec-CH-UA': '"Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"',
			'Sec-CH-UA-Mobile': '?0',
			'Sec-CH-UA-Platform': '"Windows"',
			'Sec-Fetch-Dest': 'empty',
			'Sec-Fetch-Mode': 'cors',
			'Sec-Fetch-Site': 'same-origin',
		}
		# Enumerate the underlying jar directly. Cookies.keys()/dict(Cookies) may
		# resolve duplicate cookie names and raise httpx.CookieConflict.
		cookie_names = sorted({cookie.name for cookie in client.cookies.jar})
		print(f'[AUTH] {account_name}: Refresh request cookie names: {", ".join(cookie_names)}')
		response = client.post(refresh_url, headers=refresh_headers, timeout=30)
		# Capture Set-Cookie directly from this response. Do not read rotated values
		# back through Cookies.get(name), which is ambiguous for duplicate scoped cookies.
		from http.cookies import SimpleCookie
		rotated_cookies = {}
		for set_cookie in response.headers.get_list('set-cookie'):
			parsed_cookie = SimpleCookie()
			parsed_cookie.load(set_cookie)
			for cookie_name, morsel in parsed_cookie.items():
				if cookie_name in ('new_api_refresh', 'new_api_has_session', 'session'):
					rotated_cookies[cookie_name] = morsel.value
		client._anyrouter_rotated_cookies = rotated_cookies
		rotated_names = sorted(rotated_cookies.keys())
		if rotated_names:
			print(f'[AUTH] {account_name}: Refresh response updated cookie names: {", ".join(rotated_names)}')
		else:
			print(f'[WARNING] {account_name}: Refresh succeeded but response contained no recognized rotated cookies')
		print(f'[AUTH] {account_name}: Token refresh HTTP {response.status_code}')
		if response.status_code != 200:
			try:
				error_payload = response.json()
				error_detail = error_payload.get('message') or error_payload.get('error') or error_payload.get('detail')
				if error_detail:
					print(f'[AUTH] {account_name}: Refresh rejected: {str(error_detail)[:160]}')
			except ValueError:
				pass
			return False

		payload = response.json()
		data = payload.get('data') or {}
		if isinstance(data.get('data'), dict):
			data = data['data']
		access_token = data.get('access_token') if isinstance(data, dict) else None
		if not payload.get('success') or not access_token:
			print(f'[FAILED] {account_name}: Refresh response did not contain a valid access_token')
			return False

		headers['Authorization'] = f'Bearer {access_token}'
		headers.pop(provider_config.api_user_key, None)
		print(f'[SUCCESS] {account_name}: Bearer access token refreshed')
		return True
	except (httpx.HTTPError, ValueError, KeyError) as e:
		print(f'[FAILED] {account_name}: Token refresh error: {type(e).__name__}')
		return False


def persist_rotated_cookies(account: AccountConfig, account_index: int, client: httpx.Client) -> bool:
	"""将 AnyRouter 轮换后的登录 Cookie 加密写回 production Environment Secret。"""
	token = os.getenv('GH_SECRETS_TOKEN')
	repository = os.getenv('GITHUB_REPOSITORY')
	environment = os.getenv('GITHUB_ENVIRONMENT', 'production')
	if not token or not repository:
		print('[WARNING] Cookie rotation detected but GH_SECRETS_TOKEN/GITHUB_REPOSITORY is unavailable; cannot persist rotated cookies')
		return False

	try:
		from base64 import b64decode, b64encode
		from nacl.public import PublicKey, SealedBox

		secret_raw = os.getenv('ANYROUTER_ACCOUNTS')
		accounts_data = json.loads(secret_raw) if secret_raw else None
		if not isinstance(accounts_data, list) or account_index >= len(accounts_data):
			raise ValueError('ANYROUTER_ACCOUNTS is not a valid account array')

		account_data = accounts_data[account_index]
		if not isinstance(account_data, dict) or 'cookies' not in account_data:
			raise ValueError('Account cookie configuration is invalid')

		print('[AUTH] Cookie persistence: loaded account secret payload')
		original_cookies = account_data['cookies']
		rotated_cookies = getattr(client, '_anyrouter_rotated_cookies', {})
		if not isinstance(rotated_cookies, dict) or not rotated_cookies.get('new_api_refresh'):
			raise ValueError('Refresh response did not provide a new_api_refresh cookie; refusing to persist stale credentials')
		if isinstance(original_cookies, str):
			cookie_map = parse_cookies(original_cookies)
			cookie_map.update(rotated_cookies)
			account_data['cookies'] = '; '.join(f'{key}={value}' for key, value in cookie_map.items())
		elif isinstance(original_cookies, dict):
			# Work only with the plain configuration dict. Never flatten the httpx
			# cookie jar here: it can contain same-name cookies on different paths.
			updated_cookies = {str(key): str(value) for key, value in original_cookies.items()}
			updated_cookies.update({str(key): str(value) for key, value in rotated_cookies.items()})
			account_data['cookies'] = updated_cookies
		else:
			raise ValueError('Unsupported account cookie format')
		print('[AUTH] Cookie persistence: merged rotated credentials')

		api_base = f'https://api.github.com/repos/{repository}/environments/{environment}/secrets'
		api_headers = {
			'Authorization': f'Bearer {token}',
			'Accept': 'application/vnd.github+json',
			'X-GitHub-Api-Version': '2022-11-28',
		}
		with httpx.Client(timeout=30.0) as github:
			print('[AUTH] Cookie persistence: requesting GitHub environment public key')
			key_response = github.get(f'{api_base}/public-key', headers=api_headers)
			key_response.raise_for_status()
			key_data = key_response.json()
			public_key = PublicKey(b64decode(key_data['key']))
			encrypted_value = b64encode(SealedBox(public_key).encrypt(json.dumps(accounts_data, ensure_ascii=False).encode())).decode()
			print('[AUTH] Cookie persistence: writing encrypted account secret')
			put_response = github.put(
				f'{api_base}/ANYROUTER_ACCOUNTS',
				headers=api_headers,
				json={'encrypted_value': encrypted_value, 'key_id': key_data['key_id']},
			)
			put_response.raise_for_status()

		print(f'[SUCCESS] {account.name or f"Account {account_index + 1}"}: Rotated cookies saved to {environment}/ANYROUTER_ACCOUNTS')
		return True
	except Exception as e:
		import traceback
		print(f'[FAILED] Unable to persist rotated cookies to GitHub Environment Secret: {type(e).__name__}: {str(e)[:180]}')
		traceback.print_exc()
		return False



def get_user_info(client, headers, user_info_url: str):
	"""获取用户信息"""
	try:
		response = client.get(user_info_url, headers=headers, timeout=30)

		if response.status_code == 200:
			data = response.json()
			if data.get('success'):
				user_data = data.get('data', {})
				quota = round(user_data.get('quota', 0) / 500000, 2)
				used_quota = round(user_data.get('used_quota', 0) / 500000, 2)
				return {
					'success': True,
					'quota': quota,
					'used_quota': used_quota,
					'display': f':money: Current balance: ${quota}, Used: ${used_quota}',
				}
		return {'success': False, 'error': f'Failed to get user info: HTTP {response.status_code}'}
	except Exception as e:
		return {'success': False, 'error': f'Failed to get user info: {str(e)[:50]}...'}


async def prepare_cookies(account_name: str, provider_config, user_cookies: dict) -> dict | None:
	"""准备请求所需的 cookies（可能包含 WAF cookies）"""
	waf_cookies = {}

	if provider_config.needs_waf_cookies():
		login_url = f'{provider_config.domain}{provider_config.login_path}'
		waf_cookies = await get_waf_cookies_with_playwright(account_name, login_url, provider_config.waf_cookie_names)
		if not waf_cookies:
			print(f'[FAILED] {account_name}: Unable to get WAF cookies')
			return None
	else:
		print(f'[INFO] {account_name}: Bypass WAF not required, using user cookies directly')

	return {**waf_cookies, **user_cookies}


def beijing_today() -> str:
	"""返回北京时间日期；GitHub Runner 通常使用 UTC，不能直接使用本机日期。"""
	return datetime.now(timezone(timedelta(hours=8))).date().isoformat()


def verify_anyrouter_checkin(client, account_name: str, provider_config, headers: dict) -> bool:
	"""通过 AnyRouter 月度签到状态接口核实当天是否真正签到。"""
	today = beijing_today()
	month = today[:7]
	stats_url = f'{provider_config.domain}{provider_config.sign_in_path}?month={month}'
	try:
		response = client.get(stats_url, headers=headers, timeout=30)
		print(f'[VERIFY] {account_name}: Monthly check-in query HTTP {response.status_code}')
		if response.status_code != 200:
			print(f'[FAILED] {account_name}: Unable to verify check-in from monthly records')
			return False

		payload = response.json()
		if not isinstance(payload, dict) or payload.get('success') is not True:
			print(f'[FAILED] {account_name}: Monthly check-in query returned an unsuccessful response')
			return False

		data = payload.get('data')
		stats = data.get('stats') if isinstance(data, dict) else None
		if not isinstance(stats, dict):
			print(f'[FAILED] {account_name}: Monthly check-in response is missing data.stats')
			return False

		# NewAPI/AnyRouter 将签到历史放在 data.stats.records，而不是 data.records。
		# records 允许为 null；checked_in_today 是服务端提供的当天状态。
		records = stats.get('records')
		if records is not None and not isinstance(records, list):
			print(f'[FAILED] {account_name}: Monthly check-in response contains an invalid stats.records value')
			return False

		if isinstance(records, list):
			confirmed_record = next(
				(record for record in records
				 if isinstance(record, dict) and record.get('checkin_date') == today),
				None,
			)
			if confirmed_record:
				reward = confirmed_record.get('quota_awarded')
				reward_text = f', quota_awarded={reward}' if reward is not None else ''
				print(f'[VERIFY] {account_name}: Confirmed check-in record for {today}{reward_text}')
				return True

		if stats.get('checked_in_today') is True:
			beijing_now = datetime.now(timezone(timedelta(hours=8)))
			if beijing_now.hour < 8:
				print(
					f'[WARNING] {account_name}: API reports checked_in_today=true before '
					f'08:00 Beijing; not treating the UTC-day flag as a Beijing-day record for {today}'
				)
				return False
			print(f'[VERIFY] {account_name}: API confirms checked_in_today=true for {today}')
			return True

		if stats.get('checked_in_today') is False:
			print(f'[FAILED] {account_name}: API confirms checked_in_today=false for {today}')
			return False

		print(f'[FAILED] {account_name}: Monthly check-in response has no verifiable today-status field')
		return False
	except (httpx.HTTPError, ValueError, TypeError) as e:
		print(f'[FAILED] {account_name}: Check-in verification error: {type(e).__name__}: {str(e)[:120]}')
		return False


def execute_check_in(client, account_name: str, provider_config, headers: dict):
	"""执行签到请求，并对 AnyRouter 的结果进行日期级验证。"""
	print(f'[NETWORK] {account_name}: Executing check-in')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	sign_in_url = f'{provider_config.domain}{provider_config.sign_in_path}'
	response = client.post(sign_in_url, headers=checkin_headers, timeout=30)

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')

	if response.status_code != 200:
		print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}')
		return False

	try:
		result = response.json()
	except ValueError:
		print(f'[FAILED] {account_name}: Check-in failed - Invalid JSON response')
		return False
	if not isinstance(result, dict):
		print(f'[FAILED] {account_name}: Check-in failed - Unexpected JSON response type')
		return False

	# AnyRouter 返回 success=true 时应包含当天日期和奖励；若响应不完整，
	# 或服务端声称已签到，则必须再查月度 records，不能仅凭 HTTP 200 判成功。
	if provider_config.name == 'anyrouter':
		data = result.get('data') or {}
		today = beijing_today()
		if result.get('success') is True:
			checkin_date = data.get('checkin_date') if isinstance(data, dict) else None
			if checkin_date == today:
				reward = data.get('quota_awarded')
				if reward is not None:
					print(f'[SUCCESS] {account_name}: Check-in confirmed for {today}; reward={reward}')
				else:
					print(f'[SUCCESS] {account_name}: Check-in confirmed for {today}')
				return True
			print(
				f'[WARNING] {account_name}: Check-in API returned success but '
				f'checkin_date={checkin_date!r}; verifying monthly records'
			)
			return verify_anyrouter_checkin(client, account_name, provider_config, headers)

		error_msg = str(
			result.get('msg')
			or result.get('message')
			or result.get('error')
			or result.get('detail')
			or 'Unknown error'
		)
		already_checked_keywords = ['已经签到', '已签到', '重复签到', 'already checked', 'already signed']
		if any(keyword in error_msg.lower() for keyword in already_checked_keywords):
			if verify_anyrouter_checkin(client, account_name, provider_config, headers):
				print(f'[ALREADY] {account_name}: Today\'s check-in is already completed and verified')
				return True
			print(f'[FAILED] {account_name}: Server said already checked, but today\'s record could not be verified')
			return False

		print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
		return False

	# 兼容其它 NewAPI/OneAPI Provider 的原有响应格式。
	if result.get('ret') == 1 or result.get('code') == 0 or result.get('success') is True:
		print(f'[SUCCESS] {account_name}: Check-in successful!')
		return True

	error_msg = str(result.get('msg') or result.get('message') or 'Unknown error')
	already_checked_keywords = ['已经签到', '已签到', '重复签到', 'already checked', 'already signed']
	if any(keyword in error_msg.lower() for keyword in already_checked_keywords):
		print(f'[ALREADY] {account_name}: Already checked in today (provider response)')
		return True

	print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
	return False


def format_check_in_notification(detail: dict) -> str:
	"""格式化签到通知消息

	Args:
		detail: 包含签到详情的字典

	Returns:
		格式化后的通知消息
	"""
	lines = [
		f'[CHECK-IN] {detail["name"]}',
		'  ━━━━━━━━━━━━━━━━━━━━',
		'  📍 签到前',
		f'     💵 余额: ${detail["before_quota"]:.2f}  |  📊 累计消耗: ${detail["before_used"]:.2f}',
		'  📍 签到后',
		f'     💵 余额: ${detail["after_quota"]:.2f}  |  📊 累计消耗: ${detail["after_used"]:.2f}',
	]

	# 判断是否有变化
	has_reward = detail['check_in_reward'] != 0
	has_usage = detail['usage_increase'] != 0

	if has_reward or has_usage:
		lines.append('  ━━━━━━━━━━━━━━━━━━━━')

		# 已签到但期间有使用
		if not has_reward and has_usage:
			lines.append('  ℹ️  今日已签到（期间有使用）')

		# 签到获得
		if has_reward:
			lines.append(f'  🎁 签到获得: +${detail["check_in_reward"]:.2f}')

		# 期间消耗
		if has_usage:
			lines.append(f'  📉 期间消耗: ${detail["usage_increase"]:.2f}')

		# 余额变化
		if detail['balance_change'] != 0:
			change_symbol = '+' if detail['balance_change'] > 0 else ''
			change_emoji = '📈' if detail['balance_change'] > 0 else '📉'
			lines.append(f'  {change_emoji} 余额变化: {change_symbol}${detail["balance_change"]:.2f}')
	else:
		# 无任何变化
		lines.extend(['  ━━━━━━━━━━━━━━━━━━━━', '  ℹ️  今日已签到，无变化'])

	return '\n'.join(lines)


async def check_in_account(account: AccountConfig, account_index: int, app_config: AppConfig):
	"""为单个账号执行签到操作"""
	account_name = account.get_display_name(account_index)
	print(f'\n[PROCESSING] Starting to process {account_name}')

	provider_config = app_config.get_provider(account.provider)
	if not provider_config:
		print(f'[FAILED] {account_name}: Provider "{account.provider}" not found in configuration')
		return False, None, None

	print(f'[INFO] {account_name}: Using provider "{account.provider}" ({provider_config.domain})')

	user_cookies = parse_cookies(account.cookies)
	if not user_cookies:
		print(f'[FAILED] {account_name}: Invalid configuration format')
		return False, None, None

	all_cookies = await prepare_cookies(account_name, provider_config, user_cookies)
	if not all_cookies:
		return False, None, None

	client = httpx.Client(http2=True, timeout=30.0)

	try:
		client.cookies.update(all_cookies)

		headers = {
			'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
			'Accept': 'application/json, text/plain, */*',
			'Accept-Language': 'zh-CN,zh;q=0.9',
			'Accept-Encoding': 'gzip, deflate, br, zstd',
			'Referer': provider_config.domain,
			'Origin': provider_config.domain,
			'Connection': 'keep-alive',
			'Sec-Fetch-Dest': 'empty',
			'Sec-Fetch-Mode': 'cors',
			'Sec-Fetch-Site': 'same-origin',
		}

		if provider_config.auth_refresh_path:
			if not refresh_access_token(client, account_name, provider_config, headers):
				return False, None, None
			if not persist_rotated_cookies(account, account_index, client):
				print(f'[FAILED] {account_name}: Authentication refreshed, but rotated cookies were not persisted; stopping to prevent next-run 401')
				return False, None, None
		elif account.api_user:
			headers[provider_config.api_user_key] = account.api_user

		user_info_url = f'{provider_config.domain}{provider_config.user_info_path}'
		user_info_before = get_user_info(client, headers, user_info_url)
		if user_info_before and user_info_before.get('success'):
			print(user_info_before['display'])
		elif user_info_before:
			print(user_info_before.get('error', 'Unknown error'))

		if provider_config.needs_manual_check_in():
			success = execute_check_in(client, account_name, provider_config, headers)
			# 签到后再次获取用户信息，用于计算签到收益
			user_info_after = get_user_info(client, headers, user_info_url)
			return success, user_info_before, user_info_after
		else:
			print(f'[INFO] {account_name}: Check-in completed automatically (triggered by user info request)')
			# 自动签到的情况，再次获取用户信息
			user_info_after = get_user_info(client, headers, user_info_url)
			return True, user_info_before, user_info_after

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred during check-in process - {str(e)[:50]}...')
		return False, None, None
	finally:
		client.close()


async def main():
	"""主函数"""
	print('[SYSTEM] AnyRouter.top multi-account auto check-in script started (using Playwright)')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	app_config = AppConfig.load_from_env()
	print(f'[INFO] Loaded {len(app_config.providers)} provider configuration(s)')

	accounts = load_accounts_config()
	if not accounts:
		print('[FAILED] Unable to load account configuration, program exits')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configurations')

	last_balance_hash = load_balance_hash()

	success_count = 0
	total_count = len(accounts)
	notification_content = []
	current_balances = {}
	account_check_in_details = {}  # 存储每个账号的签到详情
	need_notify = False  # 是否需要发送通知
	balance_changed = False  # 余额是否有变化

	for i, account in enumerate(accounts):
		account_key = f'account_{i + 1}'
		try:
			success, user_info_before, user_info_after = await check_in_account(account, i, app_config)
			if success:
				success_count += 1

			should_notify_this_account = False

			if not success:
				should_notify_this_account = True
				need_notify = True
				account_name = account.get_display_name(i)
				print(f'[NOTIFY] {account_name} failed, will send notification')

			# 存储签到前后的余额信息
			if user_info_after and user_info_after.get('success'):
				current_quota = user_info_after['quota']
				current_used = user_info_after['used_quota']
				current_balances[account_key] = {'quota': current_quota, 'used': current_used}

				# 计算签到收益
				if user_info_before and user_info_before.get('success'):
					before_quota = user_info_before['quota']
					before_used = user_info_before['used_quota']
					after_quota = user_info_after['quota']
					after_used = user_info_after['used_quota']

					# 计算总额度（余额 + 历史消耗）
					total_before = before_quota + before_used
					total_after = after_quota + after_used

					# 签到获得的额度 = 总额度增加量
					check_in_reward = total_after - total_before

					# 本次消耗 = 历史消耗增加量
					usage_increase = after_used - before_used

					# 余额变化
					balance_change = after_quota - before_quota

					account_check_in_details[account_key] = {
						'name': account.get_display_name(i),
						'before_quota': before_quota,
						'before_used': before_used,
						'after_quota': after_quota,
						'after_used': after_used,
						'check_in_reward': check_in_reward,  # 签到获得
						'usage_increase': usage_increase,  # 本次消耗
						'balance_change': balance_change,  # 余额变化
						'success': success,
					}

			if should_notify_this_account:
				account_name = account.get_display_name(i)
				status = '[SUCCESS]' if success else '[FAIL]'
				account_result = f'{status} {account_name}'
				if user_info_after and user_info_after.get('success'):
					account_result += f'\n{user_info_after["display"]}'
				elif user_info_after:
					account_result += f'\n{user_info_after.get("error", "Unknown error")}'
				notification_content.append(account_result)

		except Exception as e:
			account_name = account.get_display_name(i)
			print(f'[FAILED] {account_name} processing exception: {e}')
			need_notify = True  # 异常也需要通知
			notification_content.append(f'[FAIL] {account_name} exception: {str(e)[:50]}...')

	# 检查余额变化
	current_balance_hash = generate_balance_hash(current_balances) if current_balances else None
	if current_balance_hash:
		if last_balance_hash is None:
			# 首次运行
			balance_changed = True
			need_notify = True
			print('[NOTIFY] First run detected, will send notification with current balances')
		elif current_balance_hash != last_balance_hash:
			# 余额有变化
			balance_changed = True
			need_notify = True
			print('[NOTIFY] Balance changes detected, will send notification')
		else:
			print('[INFO] No balance changes detected')

	# 为有余额变化的情况添加所有成功账号到通知内容
	if balance_changed:
		for i, account in enumerate(accounts):
			account_key = f'account_{i + 1}'
			if account_key in account_check_in_details:
				detail = account_check_in_details[account_key]
				account_name = detail['name']

				# 使用格式化函数生成通知消息
				account_result = format_check_in_notification(detail)

				# 检查是否已经在通知内容中（避免重复）
				if not any(account_name in item for item in notification_content):
					notification_content.append(account_result)

	# 保存当前余额hash
	if current_balance_hash:
		save_balance_hash(current_balance_hash)

	if need_notify and notification_content:
		# 构建通知内容
		summary = [
			'[STATS] Check-in result statistics:',
			f'[SUCCESS] Success: {success_count}/{total_count}',
			f'[FAIL] Failed: {total_count - success_count}/{total_count}',
		]

		if success_count == total_count:
			summary.append('[SUCCESS] All accounts check-in requirements satisfied (new or previously verified)')
		elif success_count > 0:
			summary.append('[WARN] Some accounts check-in successful')
		else:
			summary.append('[ERROR] All accounts check-in failed')

		time_info = f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'

		notify_content = '\n\n'.join([time_info, '\n'.join(notification_content), '\n'.join(summary)])

		print(notify_content)
		notify.push_message('AnyRouter Check-in Alert', notify_content, msg_type='text')
		print('[NOTIFY] Notification sent due to failures or balance changes')
	else:
		print('[INFO] All accounts successful and no balance changes detected, notification skipped')

	# 设置退出码
	sys.exit(0 if success_count > 0 else 1)


def run_main():
	"""运行主函数的包装函数"""
	try:
		asyncio.run(main())
	except KeyboardInterrupt:
		print('\n[WARNING] Program interrupted by user')
		sys.exit(1)
	except Exception as e:
		print(f'\n[FAILED] Error occurred during program execution: {e}')
		sys.exit(1)


if __name__ == '__main__':
	run_main()
