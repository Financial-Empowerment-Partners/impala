package com.payala.impala.demo.api

import com.payala.impala.demo.model.*
import retrofit2.Response
import retrofit2.http.*

/**
 * Retrofit service interface mapping to the impala-bridge REST API.
 *
 * Every method is a `suspend` function so callers can use coroutines. Request
 * and response types are defined in the `model` package and serialised via Gson.
 *
 * @see ApiClient for the singleton that creates this service
 */
interface BridgeApiService {

    // ── Authentication ──────────────────────────────────────────────────

    /** Register or verify credentials. Returns `action = "registered"` on first use. */
    @POST("authenticate")
    suspend fun authenticate(@Body request: AuthenticateRequest): AuthenticateResponse

    /**
     * Obtain tokens. Two modes:
     * - **Login**: send `username` + `password` to receive a 14-day `refresh_token`.
     * - **Refresh**: send `refresh_token` to receive a 1-hour `temporal_token`.
     */
    @POST("token")
    suspend fun token(@Body request: TokenRequest): TokenResponse

    /**
     * Synchronous refresh-token → temporal-token exchange used by
     * [TokenRefresher] from inside an OkHttp interceptor/authenticator. This
     * MUST stay a blocking [retrofit2.Call] rather than a `suspend` function:
     * `Call.execute()` runs as an OkHttp *synchronous* call, which — unlike the
     * enqueued async call a suspend function issues — is exempt from the
     * dispatcher's per-host limit. That exemption is what prevents a burst of
     * concurrent 401s (each holding a host slot while it refreshes) from
     * starving the nested refresh of a slot and deadlocking.
     */
    @POST("token")
    fun refreshToken(@Body request: TokenRequest): retrofit2.Call<TokenResponse>

    /** Exchange an Okta access token for local JWT tokens (multi-provider SSO). */
    @POST("auth/sso/okta")
    suspend fun oktaTokenExchange(@Body request: OktaTokenExchangeRequest): TokenResponse

    /** Get Okta client configuration (no auth required). */
    @GET("auth/sso/okta/config")
    suspend fun getOktaConfig(): OktaConfigResponse

    /** Exchange a Google ID token for local JWT tokens. */
    @POST("auth/google")
    suspend fun googleTokenExchange(@Body request: GoogleTokenExchangeRequest): TokenResponse

    /** Exchange a GitHub access token for local JWT tokens. */
    @POST("auth/github")
    suspend fun gitHubTokenExchange(@Body request: GitHubTokenExchangeRequest): TokenResponse

    /** Request a single-use card-auth challenge (64 hex chars, 60-second TTL). */
    @POST("auth/card/challenge")
    suspend fun cardChallenge(@Body request: CardChallengeRequest): CardChallengeResponse

    /** Exchange a signed card-auth challenge for local JWT tokens. */
    @POST("auth/card")
    suspend fun cardTokenExchange(@Body request: CardAuthRequest): TokenResponse

    // ── Account ─────────────────────────────────────────────────────────

    /** Look up an account by its Stellar public key. */
    @GET("account")
    suspend fun getAccount(@Query("stellar_account_id") stellarAccountId: String): AccountResponse

    /** Create a new linked Stellar/Payala account. */
    @POST("account")
    suspend fun createAccount(@Body request: CreateAccountRequest): CreateAccountResponse

    /** Update mutable fields on an existing account. */
    @PUT("account")
    suspend fun updateAccount(@Body request: UpdateAccountRequest): UpdateAccountResponse

    // ── Card ────────────────────────────────────────────────────────────

    /** Register a smartcard's public keys against an account. */
    @POST("card")
    suspend fun createCard(@Body request: CreateCardRequest): CardResponse

    /** Attach a card's Stellar key (for SEP-10 sign-in) to its existing registration. */
    @PUT("card/stellar-key")
    suspend fun setCardStellarKey(@Body request: SetCardStellarKeyRequest): CardResponse

    /**
     * Attach a card's P-384 authentication key (applet 0.5) to its existing
     * registration. 200 when the key is registered, now or already; 400
     * `invalid_auth_key_binding`; 404 no such card of the caller's; 409
     * `auth_key_already_set` / `auth_key_in_use`.
     */
    @PUT("card/auth-key")
    suspend fun setCardAuthKey(@Body request: SetCardAuthKeyRequest): CardResponse

    /** Remove a registered card by its ID. Uses `@HTTP` because DELETE with a body is non-standard. */
    @HTTP(method = "DELETE", path = "card", hasBody = true)
    suspend fun deleteCard(@Body request: DeleteCardRequest): CardResponse

    // ── Transaction ─────────────────────────────────────────────────────

    /** Record a Stellar/Payala transaction in the bridge ledger. */
    @POST("transaction")
    suspend fun createTransaction(@Body request: CreateTransactionRequest): CreateTransactionResponse

    // ── MFA ─────────────────────────────────────────────────────────────

    /** List MFA enrollments (TOTP/SMS) for the given account. */
    @GET("mfa")
    suspend fun getMfa(@Query("account_id") accountId: String): List<MfaEnrollment>

    /** Verify a TOTP or SMS code during an MFA challenge. */
    @POST("mfa/verify")
    suspend fun verifyMfa(@Body request: Map<String, String>): MfaResponse

    // ── MFA Enrollment ─────────────────────────────────────────────────

    /** Enroll in MFA (TOTP or SMS). Uses UPSERT on (account_id, mfa_type). */
    @POST("mfa")
    suspend fun enrollMfa(@Body request: EnrollMfaRequest): MfaResponse

    // ── Multi-factor step-up and device keys (docs/mfa-card-pin-biometrics.md) ─

    /** The current session's MFA assurance and the account's requirement. */
    @GET("mfa/status")
    suspend fun mfaStatus(): MfaStatusResponse

    /** A single-use step-up / device-key-enrollment challenge for this account. */
    @POST("mfa/challenge")
    suspend fun mfaChallenge(): MfaChallengeResponse

    /** Add a factor (`totp`, `card`, `device`) to the current session. */
    @POST("mfa/step-up")
    suspend fun mfaStepUp(@Body request: StepUpRequest): StepUpResponse

    /** The caller's active phone device keys. */
    @GET("mfa/device-keys")
    suspend fun listDeviceKeys(): List<DeviceKeyView>

    /** Enroll a phone device key (proven by signing a `/mfa/challenge`). */
    @POST("mfa/device-keys")
    suspend fun enrollDeviceKey(@Body request: EnrollDeviceKeyRequest): EnrollDeviceKeyResponse

    /** Revoke one of the caller's device keys. */
    @DELETE("mfa/device-keys/{key_id}")
    suspend fun deleteDeviceKey(@Path("key_id") keyId: String): Response<Unit>

    /** Turn the account's own MFA requirement on or off. */
    @PUT("mfa/policy")
    suspend fun setMfaPolicy(@Body request: MfaPolicyRequest): Response<Unit>

    // ── Notify ────────────────────────────────────────────────────────

    /** List notification preferences for the authenticated user (paginated envelope). */
    @GET("notify")
    suspend fun listNotify(): PaginatedList<NotifyListItem>

    /** Create a notification preference record. */
    @POST("notify")
    suspend fun createNotify(@Body request: CreateNotifyRequest): NotifyResponse

    /** Update an existing notification preference record. */
    @PUT("notify")
    suspend fun updateNotify(@Body request: UpdateNotifyRequest): NotifyResponse

    // ── Notification Subscriptions ────────────────────────────────────

    /** List all event→medium subscriptions for the authenticated user (paginated envelope). */
    @GET("notification/subscriptions")
    suspend fun listSubscriptions(): PaginatedList<SubscriptionListItem>

    /** Subscribe to an event on a delivery medium. */
    @POST("notification/subscriptions")
    suspend fun createSubscription(@Body request: CreateSubscriptionRequest): SubscriptionResponse

    /** Enable or disable a subscription. */
    @PUT("notification/subscriptions/{id}")
    suspend fun updateSubscription(
        @Path("id") id: Int,
        @Body request: UpdateSubscriptionRequest
    ): SubscriptionResponse

    /** Remove a subscription. */
    @DELETE("notification/subscriptions/{id}")
    suspend fun deleteSubscription(@Path("id") id: Int): SubscriptionResponse

    // ── Device Token ──────────────────────────────────────────────────

    /** Register an FCM device token for push notifications. */
    @POST("device-token")
    suspend fun registerDeviceToken(@Body request: RegisterDeviceTokenRequest): DeviceTokenResponse

    /** Remove a device token (on logout or uninstall). */
    @HTTP(method = "DELETE", path = "device-token", hasBody = true)
    suspend fun deleteDeviceToken(@Body request: DeleteDeviceTokenRequest): DeviceTokenResponse

    // ── Sync ────────────────────────────────────────────────────────────

    /** Record a sync timestamp in Redis for the given account. */
    @POST("sync")
    suspend fun sync(@Body request: SyncRequest): SyncResponse

    // ── Version ─────────────────────────────────────────────────────────

    /** Retrieve bridge build info and database schema version. */
    @GET("version")
    suspend fun getVersion(): VersionResponse

    // ── Offline issuance / redemption (card transfers) ──────────────────
    // Response<T> where the status code is part of the contract (202 replay,
    // 409 counter_consumed, 503 unconfigured): callers branch on it.

    /** Public: the program key and redemption identity, or `{configured:false}`. */
    @GET("card-issuer")
    suspend fun cardIssuer(): CardIssuerResponse

    @GET("offline/cards/{card_id}")
    suspend fun offlineCard(@Path("card_id") cardId: String): OfflineCardResponse

    @POST("offline/redemptions")
    suspend fun createRedemption(@Body request: RedemptionRequest): Response<RedemptionResponse>

    @GET("offline/redemptions/{id}")
    suspend fun redemptionStatus(@Path("id") redemptionId: String): RedemptionStatusResponse

    @POST("offline/issuances")
    suspend fun createIssuance(@Body request: IssuanceRequest): Response<IssuanceResponse>

    @GET("offline/issuances/{id}")
    suspend fun issuance(@Path("id") issuanceId: String): IssuanceResponse

    @GET("offline/issuances/{id}/credit")
    suspend fun issuanceCredit(@Path("id") issuanceId: String): Response<IssuanceCreditResponse>

    @POST("offline/issuances/{id}/ack")
    suspend fun ackIssuance(@Path("id") issuanceId: String, @Body request: IssuanceAckRequest): Response<IssuanceResponse>

    /** Custodial payment from the owner's managed account (idempotency-keyed; 202 = submitted/ambiguous). */
    @POST("managed-account/sign")
    suspend fun signAndSubmit(@Body request: SignSubmitRequest): Response<SignSubmitResponse>

    @GET("managed-account/intents/{intent_id}")
    suspend fun custodialIntent(@Path("intent_id") intentId: String): CustodialIntentResponse
}
