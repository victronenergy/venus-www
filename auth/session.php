<?php

/*
 * To avoid errors from breaking http_response_code(). This makes development harder, but there
 * is no good way around this.
 */
error_reporting(0);

define("PWD_FILE", "/data/conf/vncpassword.txt");
define("RATELIMIT_FILE", "/run/php-fpm/ratelimit.json");
define("MAX_LOGIN_ATTEMPTS", 10);
define("MAX_LOCK_LEVEL", 6);
define("LOCKOUT_TIME", (2 * 60));
define("LOCKOUT_IDLE_RESET", (24 * 60 * 60));
define("SESSION_ID", "VENUS_SESSION_ID");
// venus-platform will handle the new tokens and announce them on the dbus.
define('TOKENS_DIR', '/var/volatile/tokens');
define("BLE_TOKEN_FILE", "/data/conf/bletokens.json");
define('BLE_TOKENS_DIR', '/var/volatile/bletokens');

enum VenusAuthStatus: string {
	case Allowed = "Allowed";
	case AllowedUnsecured = "AllowedUnsecured";
	case NotConfigured = "NotConfigured";
	case WrongPassword = "WrongPassword";
	case PasswordRequired = "PasswordRequired";
	case InvalidUser = "InvalidUser";
	case LockedOut = "LockedOut";

	public function toString(): string {
		return $this->value;
	}
}

function venus_session_start(bool $readonly = false)
{
	if (session_start([
		'cookie_lifetime' => 365 * 24 * 60 * 60,
		'gc_maxlifetime' => 365 * 24 * 60 * 60,
		'read_and_close'  => $readonly,
		'name' => SESSION_ID,
		'save_path' => '/data/var/lib/venus-www-sessions'
	]) === false) {
			http_response_code(500); // Internal Server Error
			exit();
	}
}

class LockedOutInfo implements JsonSerializable {
	public $last_attempt_at;
	public $attempts_left;
	public $lockedout_level;
	public $lockedout_till;
	public $stamp;

	public static $ratelimit_file = RATELIMIT_FILE;

	// note: use load instead, a flock will be held till close is called or
	// the object is destructed.
	private function __construct($fh, mixed $data = [])
	{
		$this->last_attempt_at = $data->last_attempt_at ?? 0;
		$this->attempts_left = $data->attempts_left ?? MAX_LOGIN_ATTEMPTS;
		$this->lockedout_level = $data->lockedout_level ?? 0;
		$this->lockedout_till = $data->lockedout_till ?? 0;

		$this->fh = $fh;
		$this->stamp = hrtime()[0];
	}

	public function __destruct()
	{
		$this->close();
	}

	public function jsonSerialize(): mixed
	{
		return [
			'last_attempt_at' => $this->last_attempt_at,
			'attempts_left' => $this->attempts_left,
			'lockedout_level' => $this->lockedout_level,
			'lockedout_till' => $this->lockedout_till
		];
	}

	public function lockedOutDuration(): int
	{
		if ($this->lockedout_till === 0)
			return 0;

		if ($this->stamp > $this->lockedout_till)
			return 0;

		return $this->lockedout_till - $this->stamp;
	}

	public static function load(): LockedOutInfo
	{
		$fh = fopen(self::$ratelimit_file, "c+");

		if ($fh  === false) {
			http_response_code(500); // Internal Server Error
			exit(1);
		}

		flock($fh, LOCK_EX);

		$json = fgets($fh);
		$info = json_decode($json);
		$ret = new LockedOutInfo($fh, $info);

		return $ret;
	}

	public function save()
	{
		ftruncate($this->fh, 0);
		fseek($this->fh, 0);
		$json = json_encode($this);
		fwrite($this->fh, $json);
		fflush($this->fh);
	}

	// note: close also unlocks the file
	public function close()
	{
		if ($this->fh === false)
			return;

		fclose($this->fh);
		$this->fh = false;
	}

	private function reset()
	{
		$this->attempts_left = MAX_LOGIN_ATTEMPTS;
		$this->lockedout_level = 0;
		$this->lockedout_till = 0;
	}

	public function loginAttempted(bool $correct)
	{
		if ($correct) {
			$this->reset();
		} else {
			// When left alone for a long time, reset the lock level.
			if ($this->last_attempt_at !== 0 && $this->last_attempt_at < $this->stamp &&
					($this->stamp - $this->last_attempt_at) > LOCKOUT_IDLE_RESET)
				$this->reset();

			if ($this->attempts_left)
				$this->attempts_left--;

			if ($this->attempts_left === 0) {
				if ($this->lockedout_level < MAX_LOCK_LEVEL)
					$this->lockedout_level++;

				$this->attempts_left = 1;
				$duration = pow(2, $this->lockedout_level - 1) * LOCKOUT_TIME;
				$this->lockedout_till = $this->stamp + $duration;
			}
		}

		$this->last_attempt_at = $this->stamp;
		$this->save();
	}

	private $fh;
};

// only check if a password is valid
// Note: the optional info can be used to report the current lock status.
// It is closed though, so it cannot be modified.
function venus_authenticate(?string $password, &$info = null): VenusAuthStatus
{
	$configured = file_exists(PWD_FILE);
	if (!$configured)
		return VenusAuthStatus::NotConfigured;

	$hash = @file_get_contents(PWD_FILE);
	if ($hash === false) {
		http_response_code(500); // Internal Server Error
		exit();
	}

	$hash = trim($hash);
	if ($hash === "")
		return VenusAuthStatus::AllowedUnsecured;

	if (is_null($password))
		return VenusAuthStatus::PasswordRequired;

	$info = LockedOutInfo::load();

	$lockout_duration = $info->lockedOutDuration();
	if ($lockout_duration > 0) {
		$info->close();
		return VenusAuthStatus::LockedOut;
	}

	$correct = password_verify($password, $hash);
	$info->loginAttempted($correct);
	$info->close();

	return ($correct === true ? VenusAuthStatus::Allowed : VenusAuthStatus::WrongPassword);
}

// like above, only succeeds if the basic password matches
function venus_authenticate_basic_auth(&$info = null): VenusAuthStatus
{
	if ($_SERVER['PHP_AUTH_USER'] !== "remoteconsole")
		return VenusAuthStatus::InvalidUser;

	return venus_authenticate($_SERVER['PHP_AUTH_PW'] ?? null, $info);
}

/*
 * Check if the password is valid or if this is an already logged in user
 * For a valid login it will start a session, if not the session will be
 * destroyed, to prevent having a lot of invalid session files.
 * Passing no password or null is fine, the function only checks if there
 * is a valid sessions in that case.
 */
function venus_authenticate_session(?string $password = null, &$info = null): VenusAuthStatus
{
	$status = venus_authenticate($password, $info);

	// note: don't start a session in this case, since requests without proper cookie
	// support will cause lots of session files.
	if ($status === VenusAuthStatus::AllowedUnsecured)
		return $status;

	if ($status === VenusAuthStatus::Allowed) {
		venus_session_start();
		$_SESSION["remoteconsole-authenticated"] = true;
		return $status;
	}

	if (!isset($_COOKIE[SESSION_ID]))
		return $status;

	venus_session_start();

	if (!empty($_SESSION["remoteconsole-authenticated"]))
		return VenusAuthStatus::Allowed;

	return $status;
}

function generate_random_string(int $length = 32): string
{
	$characters = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
	$charactersLength = strlen($characters);
	$randomString = '';
	for ($i = 0; $i < $length; $i++)
		$randomString .= $characters[random_int(0, $charactersLength - 1)];

	return $randomString;
}

function get_system_uptime_in_seconds(): int
{
	$uptimeFile = '/proc/uptime';

	if (!is_readable($uptimeFile))
		return -1;

	$content = file_get_contents($uptimeFile);

	if ($content === false)
		return -1;

	$parts = explode(' ', $content);
	return intval($parts[0]);
}

// Venus Platform sets the pairing mode.
function in_pairing_mode() : bool
{
	static $signal_file = "/var/volatile/tokens/pairing.json";

	if (!file_exists($signal_file))
		return false;

	$bytes = file_get_contents($signal_file);

	if ($bytes === false)
		return false;

	$data = json_decode($bytes);

	if ($data === false)
		return false;

	if (!property_exists($data, 'expires_at'))
		return false;

	$current_uptime = get_system_uptime_in_seconds();

	if ($current_uptime < 0)
		return false;

	$expires_at = intval($data->expires_at);
	return $expires_at > $current_uptime;
}

/*
 * Places a json file with the token to be added to the token database.
 * Venus Platform will look at the watched dir and actually add them.
 *
 * note: $dir should be on the same parition as /tmp
 */
function place_token_request(string $watched_dir, string $token_name, string $hash): void
{
	if (!is_dir($watched_dir))
		throw new Exception("Directory $watched_dir is not there.");

	if (!is_writable($watched_dir))
		throw new Exception("Directory $watched_dir is not writable.");

	$tmp_path = tempnam("/tmp", "tmp_new_token_");
	if ($tmp_path === false)
		throw new Exception("Can't create temp file for token generation");

	$user_data = [
		'token_name' => $token_name,
		'password_hash' => $hash
	];
	$new_json_text = json_encode($user_data, JSON_UNESCAPED_SLASHES);

	$tmp_file_handle = fopen($tmp_path, "w");

	if ($tmp_file_handle === false)
		throw new Exception("Can't open file for writing");

	$write_result = fwrite($tmp_file_handle, $new_json_text);
	fsync($tmp_file_handle);
	fclose($tmp_file_handle);

	if ($write_result === false) {
		unlink($tmp_path);
		throw new Exception("Failed to write new tokens file");
	}

	// Save the file uniquely per token_name, if multiple simultaneous request are
	// made the last one will win. base64 encode it, so .. and / etc cannot be used
	// to write to a different directory.
	$new_token_file_path = $watched_dir . "/" . base64_encode($token_name) . ".json";
	if (rename($tmp_path, $new_token_file_path) === false) {
		unlink($tmp_path);
		throw new Exception("Renaming to final file failed");
	}
}

function place_token_request_bcrypt(string $watched_dir, string $token_name, string $password): void
{
	$hash = password_hash($password, PASSWORD_BCRYPT);
	place_token_request($watched_dir, $token_name, $hash);
}

// NOTE: only to be used with a long random password!
function place_token_request_sha256(string $dir, string $token_name, string $password): void
{
	$hash = '$sha256$$' . hash('sha256', $password);
	place_token_request($dir, $token_name, $hash);
}

function verify_sha256_hash(string $provided_token, string $stored_string): bool
{
	$parts = explode('$', $stored_string);

	// Format check: expects ["", "sha256", "", "<hash>"]
	if (count($parts) !== 4 || $parts[1] !== 'sha256')
		return false;

	$hash = $parts[3];
	$computed_hash = hash('sha256', $provided_token);

	return hash_equals($hash, $computed_hash);
}

function venus_authenticate_ble_token(?string $token_name, ?string $password): VenusAuthStatus
{
	$configured = file_exists(PWD_FILE);
	if (!$configured)
		return VenusAuthStatus::NotConfigured;

	$hash = @file_get_contents(PWD_FILE);
	if ($hash === false) {
		http_response_code(500); // Internal Server Error
		exit();
	}

	if (trim($hash) === "")
		return VenusAuthStatus::AllowedUnsecured;

	if (is_null($token_name))
		return VenusAuthStatus::InvalidUser;

	if (is_null($password))
		return VenusAuthStatus::PasswordRequired;

	$json = @file_get_contents(BLE_TOKEN_FILE);
	if ($json === false)
		return VenusAuthStatus::NotConfigured;

	$tokens = json_decode($json);
	if ($tokens === null)
		return VenusAuthStatus::NotConfigured;

	if (!is_array($tokens))
		return VenusAuthStatus::NotConfigured;

	$hash = null;
	foreach ($tokens as $token) {
		if (!is_object($token) || !isset($token->token_name) || !is_string($token->token_name) ||
			!isset($token->password_hash) || !is_string($token->password_hash))
			continue;

		if ($token->token_name === $token_name) {
			$hash = $token->password_hash;
			break;
		}
	}

	if ($hash === null)
		return VenusAuthStatus::InvalidUser;

	$correct = verify_sha256_hash($password, $hash);
	return ($correct === true ? VenusAuthStatus::Allowed : VenusAuthStatus::WrongPassword);
}
