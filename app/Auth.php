<?php
declare(strict_types=1);

final class Auth
{
    public function __construct(private PDO $db, private Closure $send) {}

    // Users must be at least 18 years old to register.
    public const MIN_AGE = 18;

    public static function birthdate(string $value, ?DateTimeImmutable $today = null): string
    {
        $today ??= new DateTimeImmutable('today');
        $date = DateTimeImmutable::createFromFormat('!Y-m-d', $value);
        if (!$date || $date->format('Y-m-d') !== $value || $date > $today || $date->diff($today)->y > 120) {
            throw new InvalidArgumentException('Enter a valid birthdate.');
        }
        if ($date->diff($today)->y < self::MIN_AGE) {
            throw new InvalidArgumentException('You must be at least ' . self::MIN_AGE . ' years old to create an account.');
        }
        return $value;
    }

    /** Latest birthdate that is old enough today; used as the date picker's max. */
    public static function latestBirthdate(?DateTimeImmutable $today = null): string
    {
        return ($today ?? new DateTimeImmutable('today'))->modify('-' . self::MIN_AGE . ' years')->format('Y-m-d');
    }

    public static function email(string $email): string
    {
        // Explicit case-insensitive identity policy; do not strip dots or plus tags.
        $email = strtolower(trim($email));
        if (strlen($email) > 254 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new InvalidArgumentException('Enter a valid email address.');
        }
        return $email;
    }

    public function limit(string $bucket, int $maximum, int $seconds): void
    {
        $key = hash('sha256', $bucket);
        $now = time();
        $q = $this->db->prepare('INSERT INTO rate_limits(bucket,count,expires_at) VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET count=CASE WHEN expires_at<=? THEN 1 ELSE count+1 END, expires_at=CASE WHEN expires_at<=? THEN excluded.expires_at ELSE expires_at END RETURNING count');
        $q->execute([$key, $now + $seconds, $now, $now]);
        $count = (int)$q->fetchColumn();
        $q->closeCursor();
        if ($count > $maximum) throw new DomainException('Too many attempts. Please try again later.');
    }

    private static function namePart(string $value, string $label, bool $required): string
    {
        $normalized = preg_replace('/\s+/u', ' ', $value);
        if ($normalized === null || str_contains($normalized, "\0")) throw new InvalidArgumentException("Enter a valid $label.");
        $value = trim($normalized);
        if ($required && $value === '') throw new InvalidArgumentException("Enter your $label.");
        if (mb_strlen($value) > 80) throw new InvalidArgumentException("Use up to 80 characters for your $label.");
        return $value;
    }

    public function register(string $firstName, string $lastName, string $email, string $password, string $birthdate, ?string $middleName = null): void
    {
        $firstName = self::namePart($firstName, 'first name', true);
        $lastName = self::namePart($lastName, 'last name', true);
        $middleName = self::namePart($middleName ?? '', 'middle name', false);
        $email = self::email($email);
        $birthdate = self::birthdate($birthdate);
        $hash = self::passwordHash($password);
        $q = $this->db->prepare('INSERT INTO users(public_id,first_name,middle_name,last_name,birthdate,email,password_hash,created_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(email) DO NOTHING');
        $q->execute([bin2hex(random_bytes(16)), $firstName, $middleName === '' ? null : $middleName, $lastName, $birthdate, $email, $hash, time()]);
        // Existing registrations never overwrite a password or trigger another email.
        if ($q->rowCount() === 1) $this->sendVerification((int)$this->db->lastInsertId(), $email);
    }

    private static function passwordHash(string $password): string
    {
        // 72-byte ceiling prevents bcrypt truncation on PHP installations without Argon2.
        if (strlen($password) > 72 || str_contains($password, "\0")) {
            throw new InvalidArgumentException('Use no more than 72 bytes for your password.');
        }
        // A symbol is anything that is not a letter, number or space.
        if (mb_strlen($password) < 10 || !preg_match('/\p{Lu}/u', $password) || !preg_match('/\p{N}/u', $password) || !preg_match('/[^\p{L}\p{N}\s]/u', $password)) {
            throw new InvalidArgumentException('Your password needs at least 10 characters, including a capital letter, a number and a symbol.');
        }
        return password_hash($password, PASSWORD_DEFAULT);
    }

    /** Sends a reset link to an active account. Says nothing about whether the account exists. */
    public function requestReset(string $email): void
    {
        $email = self::email($email);
        $q = $this->db->prepare("SELECT id FROM users WHERE email=? AND status='active'");
        $q->execute([$email]);
        $id = $q->fetchColumn();
        if ($id === false) return;
        $raw = bin2hex(random_bytes(32));
        $hash = hash('sha256', $raw);
        // Only the newest link works.
        $this->db->prepare('DELETE FROM password_reset_tokens WHERE user_id=?')->execute([$id]);
        $this->db->prepare('INSERT INTO password_reset_tokens(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)')->execute([$hash, $id, time() + 3600, time()]);
        try {
            ($this->send)($email, $raw, 'reset');
        } catch (Throwable $error) {
            $this->db->prepare('DELETE FROM password_reset_tokens WHERE token_hash=?')->execute([$hash]);
            error_log('ARCHIspace: password reset email transport failed.');
            throw new RuntimeException('Email delivery is temporarily unavailable. Please try again later.');
        }
    }

    /** Redeems a reset link once. Signs out every existing session and, since the link proves the inbox, verifies the email. */
    public function resetPassword(string $raw, string $password): bool
    {
        $hash = self::passwordHash($password);
        if (!preg_match('/^[a-f0-9]{64}$/D', $raw)) return false;
        $this->db->beginTransaction();
        try {
            $q = $this->db->prepare('DELETE FROM password_reset_tokens WHERE token_hash=? AND expires_at>? RETURNING user_id');
            $q->execute([hash('sha256', $raw), time()]);
            $id = $q->fetchColumn();
            $q->closeCursor();
            if ($id === false) { $this->db->rollBack(); return false; }
            $this->db->prepare('UPDATE users SET password_hash=?, session_version=session_version+1, verified_at=coalesce(verified_at,?) WHERE id=?')->execute([$hash, time(), $id]);
            $this->db->prepare('DELETE FROM password_reset_tokens WHERE user_id=?')->execute([$id]);
            $this->db->prepare('DELETE FROM verification_tokens WHERE user_id=?')->execute([$id]);
            $this->db->commit();
            return true;
        } catch (Throwable $error) {
            $this->db->rollBack();
            throw $error;
        }
    }

    public function resend(string $email): void
    {
        $email = self::email($email);
        $q = $this->db->prepare('SELECT id FROM users WHERE email=? AND verified_at IS NULL');
        $q->execute([$email]);
        $id = $q->fetchColumn();
        if ($id !== false) $this->sendVerification((int)$id, $email);
    }

    // A 6-digit code is guessable in bulk, so it is short-lived, tied to one account, and
    // callers must rate-limit verify() attempts per email and per IP.
    private static function codeHash(int $userId, string $code): string
    {
        return hash('sha256', $userId . ':' . $code);
    }

    private function sendVerification(int $id, string $email): void
    {
        $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        $hash = self::codeHash($id, $code);
        // Only the newest code works.
        $this->db->prepare('DELETE FROM verification_tokens WHERE user_id=?')->execute([$id]);
        $q = $this->db->prepare('INSERT INTO verification_tokens(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)');
        $q->execute([$hash, $id, time() + 600, time()]);
        try {
            ($this->send)($email, $code);
        } catch (Throwable $error) {
            $this->db->prepare('DELETE FROM verification_tokens WHERE token_hash=?')->execute([$hash]);
            // No SMTP credentials, email addresses, or verification links in logs.
            error_log('ARCHIspace: verification email transport failed.');
            throw new RuntimeException('Email delivery is temporarily unavailable. Please request a new code later.');
        }
    }

    public function verify(string $email, string $code): bool
    {
        $code = preg_replace('/\s+/', '', $code) ?? '';
        if (!preg_match('/^\d{6}$/D', $code)) return false;
        $q = $this->db->prepare('SELECT id FROM users WHERE email=? AND verified_at IS NULL');
        $q->execute([self::email($email)]);
        $userId = $q->fetchColumn();
        if ($userId === false) return false;
        $this->db->beginTransaction();
        try {
            // DELETE RETURNING makes one-time redemption atomic even under concurrent requests.
            $q = $this->db->prepare('DELETE FROM verification_tokens WHERE token_hash=? AND user_id=? AND expires_at>? RETURNING user_id');
            $q->execute([self::codeHash((int)$userId, $code), $userId, time()]);
            $id = $q->fetchColumn();
            $q->closeCursor();
            if ($id === false) { $this->db->rollBack(); return false; }
            $this->db->prepare('UPDATE users SET verified_at=? WHERE id=? AND verified_at IS NULL')->execute([time(), $id]);
            $this->db->prepare('DELETE FROM verification_tokens WHERE user_id=?')->execute([$id]);
            $this->db->commit();
            return true;
        } catch (Throwable $error) {
            $this->db->rollBack();
            throw $error;
        }
    }

    public function login(string $email, string $password): array
    {
        $email = self::email($email);
        $q = $this->db->prepare('SELECT * FROM users WHERE email=?');
        $q->execute([$email]);
        $user = $q->fetch(PDO::FETCH_ASSOC);
        // Perform the same password-hash work for known and unknown accounts.
        $dummy = password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT);
        $valid = password_verify($password, $user ? $user['password_hash'] : $dummy);
        if (!$user || !$valid || $user['status'] !== 'active') throw new DomainException('Email or password is incorrect.');
        if (!$user['verified_at']) throw new DomainException('Verify your email before signing in. You can get a new verification code below.');
        if (password_needs_rehash($user['password_hash'], PASSWORD_DEFAULT)) {
            $this->db->prepare('UPDATE users SET password_hash=? WHERE id=?')->execute([password_hash($password, PASSWORD_DEFAULT), $user['id']]);
        }
        unset($user['password_hash']);
        return $user;
    }
}
