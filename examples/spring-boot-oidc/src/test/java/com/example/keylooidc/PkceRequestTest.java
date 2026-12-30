package com.example.keylooidc;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

class PkceRequestTest {
    /** Both client types must send S256 and retain the matching verifier for the token exchange. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void authorizationRequestsUseS256(boolean confidential) throws Exception {
        var registration = ClientRegistration.withRegistrationId("keylo")
                .clientId("test-client")
                .clientSecret(confidential ? "test-only-secret" : "")
                .clientAuthenticationMethod(confidential
                        ? ClientAuthenticationMethod.CLIENT_SECRET_BASIC : ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://127.0.0.1:8080/login/oauth2/code/keylo")
                .authorizationUri("https://issuer.example/authorize")
                .tokenUri("https://issuer.example/token")
                .scope("openid")
                .build();
        var resolver = new DefaultOAuth2AuthorizationRequestResolver(
                new InMemoryClientRegistrationRepository(registration), "/oauth2/authorization");
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        var request = resolver.resolve(new MockHttpServletRequest("GET", "/oauth2/authorization/keylo"), "keylo");
        var verifier = (String) request.getAttributes().get("code_verifier");
        var digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        var challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(digest);

        assertThat(request.getAdditionalParameters()).containsEntry("code_challenge_method", "S256")
                .containsEntry("code_challenge", challenge);
    }
}
