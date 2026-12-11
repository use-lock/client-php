<?php

declare(strict_types=1);

namespace Lock\Client\Auth\Tokens;

use DateTimeInterface;
use Lcobucci\JWT\UnencryptedToken;
use Lock\Client\Auth\AccessToken;
use Lock\Client\Auth\OidcException;

/**
 * Validates RFC 9068 access tokens for a resource server. The audience is the
 * resource the token must be aimed at: the realm URL by default, or the RFC
 * 8707 resource your API was registered as.
 *
 * Validation is stateless: a token revoked at Lock stays valid here until it expires.
 */
class AccessTokenValidator extends TokenValidator
{
    public function __construct(
        JwksKeyResolver $keys,
        string $issuer,
        string $audience,
        int $leeway = 60,
    ) {
        parent::__construct($keys, $issuer, $audience, $leeway);
    }

    public function validate(string $accessToken): AccessToken
    {
        $token = $this->verify($accessToken);
        $claims = $token->claims();
        $now = time();

        $exp = $this->timestamp($token, 'exp');
        if ($now > $exp + $this->leeway) {
            throw new OidcException('The access token has expired.');
        }

        $nbf = $this->timestamp($token, 'nbf', required: false);
        if ($nbf !== null && $now + $this->leeway < $nbf) {
            throw new OidcException('The access token is not yet valid.');
        }

        $iat = $this->timestamp($token, 'iat', required: false);
        if ($iat !== null && $now + $this->leeway < $iat) {
            throw new OidcException('The access token was issued in the future.');
        }

        $sub = $claims->get('sub');
        if (! is_string($sub) || $sub === '') {
            throw new OidcException('The access token is missing a subject.');
        }

        $clientId = $claims->get('client_id');
        if (! is_string($clientId) || $clientId === '') {
            throw new OidcException('The access token is missing a client_id.');
        }

        return AccessToken::fromClaims($accessToken, array_map(
            fn (mixed $value): mixed => $value instanceof DateTimeInterface ? $value->getTimestamp() : $value,
            $claims->all(),
        ));
    }

    protected function tokenName(): string
    {
        return 'access token';
    }

    /**
     * RFC 9068 §4: the typ header tells an access token apart from an ID token
     * signed with the same key.
     */
    protected function assertHeaders(UnencryptedToken $token): void
    {
        $typ = $token->headers()->get('typ');

        if (! is_string($typ) || ! in_array(strtolower($typ), ['at+jwt', 'application/at+jwt'], true)) {
            throw new OidcException('The access token has an invalid typ header.');
        }
    }
}
