<?php
declare(strict_types=1);

namespace MediamtxAuth\Security;

use InvalidArgumentException;

final class Totp
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    private const DEFAULT_DIGITS = 6;
    private const DEFAULT_PERIOD = 30;

    public function generateSecret(int $bytes = 20): string
    {
        if ($bytes < 10) {
            $bytes = 10;
        }
        $random = random_bytes($bytes);
        return $this->base32Encode($random);
    }

    public function buildOtpAuthUri(string $label, string $issuer, string $secret, int $digits = self::DEFAULT_DIGITS, int $period = self::DEFAULT_PERIOD): string
    {
        $encodedLabel = rawurlencode($label);
        $encodedIssuer = rawurlencode($issuer);
        $encodedSecret = rawurlencode($secret);
        return sprintf('otpauth://totp/%s?secret=%s&issuer=%s&digits=%d&period=%d', $encodedLabel, $encodedSecret, $encodedIssuer, $digits, $period);
    }

    public function verifyCode(string $secret, string $code, int $window = 1, int $digits = self::DEFAULT_DIGITS, int $period = self::DEFAULT_PERIOD): bool
    {
        $code = trim($code);
        if ($code === '' || !ctype_digit($code)) {
            return false;
        }
        if (strlen($code) !== $digits) {
            $code = str_pad($code, $digits, '0', STR_PAD_LEFT);
        }

        $key = $this->base32Decode($secret);
        $time = (int) floor(time() / $period);
        for ($i = -$window; $i <= $window; $i++) {
            $counter = $time + $i;
            $generated = $this->generateTotp($key, $counter, $digits);
            if (hash_equals($generated, $code)) {
                return true;
            }
        }
        return false;
    }

    private function generateTotp(string $key, int $counter, int $digits): string
    {
        $counterBytes = $this->packCounter($counter);
        $hash = hash_hmac('sha1', $counterBytes, $key, true);
        $offset = ord(substr($hash, -1)) & 0x0F;
        $binary = ((ord($hash[$offset]) & 0x7F) << 24)
            | ((ord($hash[$offset + 1]) & 0xFF) << 16)
            | ((ord($hash[$offset + 2]) & 0xFF) << 8)
            | (ord($hash[$offset + 3]) & 0xFF);
        $otp = $binary % (10 ** $digits);
        return str_pad((string) $otp, $digits, '0', STR_PAD_LEFT);
    }

    private function packCounter(int $counter): string
    {
        $high = ($counter >> 32) & 0xFFFFFFFF;
        $low = $counter & 0xFFFFFFFF;
        return pack('N2', $high, $low);
    }

    private function base32Encode(string $data): string
    {
        $alphabet = self::BASE32_ALPHABET;
        $encoded = '';
        $buffer = 0;
        $bitsLeft = 0;
        $length = strlen($data);

        for ($i = 0; $i < $length; $i++) {
            $buffer = ($buffer << 8) | ord($data[$i]);
            $bitsLeft += 8;
            while ($bitsLeft >= 5) {
                $bitsLeft -= 5;
                $index = ($buffer >> $bitsLeft) & 0x1F;
                $encoded .= $alphabet[$index];
            }
        }

        if ($bitsLeft > 0) {
            $buffer <<= (5 - $bitsLeft);
            $index = $buffer & 0x1F;
            $encoded .= $alphabet[$index];
        }

        return $encoded;
    }

    private function base32Decode(string $value): string
    {
        $value = strtoupper(preg_replace('/[^A-Z2-7]/', '', $value ?? ''));
        if ($value === '') {
            throw new InvalidArgumentException('TOTP secret is empty');
        }
        $alphabet = self::BASE32_ALPHABET;
        $flipped = array_flip(str_split($alphabet));
        $buffer = 0;
        $bitsLeft = 0;
        $decoded = '';

        $length = strlen($value);
        for ($i = 0; $i < $length; $i++) {
            $char = $value[$i];
            if (!isset($flipped[$char])) {
                throw new InvalidArgumentException('Invalid base32 character');
            }
            $buffer = ($buffer << 5) | $flipped[$char];
            $bitsLeft += 5;
            if ($bitsLeft >= 8) {
                $bitsLeft -= 8;
                $decoded .= chr(($buffer >> $bitsLeft) & 0xFF);
            }
        }

        return $decoded;
    }
}
