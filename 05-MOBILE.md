# 05 — MOBILE

## iOS & Android Platform-Specific Hardening

> Cross-reference: [04-ARCHITECTURE.md](04-ARCHITECTURE.md) §2 for client architecture
> Cross-reference: [04-ARCHITECTURE.md](04-ARCHITECTURE.md) §5 for TEE integration
> Cross-reference: [01-COMPLIANCE.md](01-COMPLIANCE.md) §5 for DISA STIG requirements

---

## Table of Contents

1. [Platform Requirements](#1-platform-requirements)
2. [iOS Hardening](#2-ios-hardening)
3. [Android Hardening](#3-android-hardening)
4. [CAC/PIV Integration](#4-cacpiv-integration)
5. [Biometric Authentication](#5-biometric-authentication)
6. [Data Protection](#6-data-protection)
7. [Push Notifications](#7-push-notifications)
8. [MDM Integration](#8-mdm-integration)
9. [App Lifecycle Security](#9-app-lifecycle-security)
10. [Anti-Tampering & Integrity](#10-anti-tampering--integrity)
11. [Accessibility & Usability](#11-accessibility--usability)
12. [Platform-Specific Testing](#12-platform-specific-testing)

---

## 1. Platform Requirements

### 1.1 Minimum Supported Versions

| Platform | Minimum Version | Rationale |
|---|---|---|
| **iOS** | 16.0 | CryptoTokenKit improvements; required Secure Enclave APIs |
| **Android** | API 31 (Android 12) | BiometricPrompt maturity; StrongBox improvements |
| **Rust toolchain** | 1.75+ | `async fn` in traits; stable features needed |

### 1.2 Required Hardware

| Capability | iOS | Android |
|---|---|---|
| Secure Enclave / TEE | Required (all modern iPhones) | Required (StrongBox preferred, TEE minimum) |
| NFC | Required for CAC/PIV contactless | Required for CAC/PIV contactless |
| Smart card reader | Lightning/USB-C reader supported | USB-C/OTG reader supported |
| Biometrics | Face ID or Touch ID | Fingerprint or face unlock (Class 3) |
| Full-disk encryption | Always-on (iOS default) | Must be verified at launch |

### 1.3 GFE Assumptions

- Devices are **MDM-managed** (Workspace ONE, MobileIron, Intune, etc.)
- Devices are **not jailbroken/rooted** (enforced by MDM + app checks)
- Devices have **current OS patches** (enforced by MDM compliance policy)
- Devices have **CAC reader available** (built-in NFC or external reader)

---

## 2. iOS Hardening

### 2.1 App Transport Security

```xml
<!-- Info.plist — Strict ATS -->
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    <!-- No exceptions — all connections must be TLS 1.3 -->
</dict>
```

### 2.2 Keychain Configuration

```swift
// Identity key storage — maximum protection
let query: [String: Any] = [
    kSecClass: kSecClassGenericPassword,
    kSecAttrService: "com.dow.tsm.identity-key",
    kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    kSecAttrAccessControl: SecAccessControlCreateWithFlags(
        nil,
        .privateKeyUsage,
        [.biometryCurrentSet, .devicePasscode],
        nil
    )!,
    kSecAttrSynchronizable: false,          // NEVER sync to iCloud
    kSecValueData: wrappedKeyData
]
```

**Key Keychain Attributes:**

| Attribute | Value | Rationale |
|---|---|---|
| `kSecAttrAccessible` | `WhenUnlockedThisDeviceOnly` | No access when locked; no migration to new device |
| `kSecAttrSynchronizable` | `false` | Never sync keys to iCloud Keychain |
| `kSecAttrAccessControl` | Biometry + Passcode | Require biometric or passcode for access |
| Secure Enclave wrapping | AES-256 key in SE | Hardware-bound protection for all key material |

### 2.3 Data Protection Classes

| Data | Protection Class | Behavior |
|---|---|---|
| Identity keys | `NSFileProtectionComplete` | Unavailable when device locked |
| Session state DB | `NSFileProtectionComplete` | Unavailable when locked |
| Message database | `NSFileProtectionComplete` | Unavailable when locked |
| Cached thumbnails | `NSFileProtectionComplete` | Unavailable when locked |
| Push token | `NSFileProtectionCompleteUntilFirstUserAuthentication` | Available after first unlock (needed for push) |

### 2.4 Screenshot Prevention

```swift
// In SceneDelegate or SwiftUI App
func sceneDidBecomeActive(_ scene: UIScene) {
    guard let windowScene = scene as? UIWindowScene else { return }
    for window in windowScene.windows {
        // Detect screen capture
        NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil, queue: .main
        ) { _ in
            if UIScreen.main.isCaptured {
                // Overlay opaque view to hide content
                self.showSecurityOverlay()
            }
        }
    }
}

// NOTE: The UITextField.isSecureTextEntry trick (hijacking the secure text
// field's layer to prevent screenshots) is a widely-shared hack but relies on
// UNDOCUMENTED UIKit internals. Apple may break it in any iOS update.
//
// PRIMARY defense: UIScreen.capturedDidChangeNotification (above) — documented API.
// SECONDARY defense: The UITextField trick below — use as defense-in-depth only.
// LIMITATION: Neither approach prevents an external camera photographing the screen.
// This is a documented accepted risk mitigated by physical security (SCIF/controlled area).
private func makeSecure(_ view: UIView) {
    let field = UITextField()
    field.isSecureTextEntry = true
    view.addSubview(field)
    field.centerYAnchor.constraint(equalTo: view.centerYAnchor).isActive = true
    view.layer.superlayer?.addSublayer(field.layer)
    field.layer.sublayers?.first?.addSublayer(view.layer)
}
```

### 2.5 Backup Exclusion

```swift
// Exclude all app data from iCloud/iTunes backup
var url = getDocumentsDirectory()
var resourceValues = URLResourceValues()
resourceValues.isExcludedFromBackup = true
try url.setResourceValues(resourceValues)
```

### 2.6 Clipboard Protection

```swift
// Prevent copy/paste of message content to other apps
// Use UIPasteboard.general.setItems([], options: [
//     .localOnly: true,
//     .expirationDate: Date().addingTimeInterval(60)
// ])

// Better: Override canPerformAction to disable copy entirely
override func canPerformAction(_ action: Selector, withSender sender: Any?) -> Bool {
    if action == #selector(copy(_:)) || action == #selector(paste(_:)) {
        return false
    }
    return super.canPerformAction(action, withSender: sender)
}
```

### 2.7 Jailbreak Detection

```swift
func isDeviceCompromised() -> Bool {
    // 1. Check for common jailbreak files
    let paths = [
        "/Applications/Cydia.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
        "/private/var/lib/apt/"
    ]
    for path in paths {
        if FileManager.default.fileExists(atPath: path) { return true }
    }

    // 2. Check if app can write outside sandbox
    let testPath = "/private/jailbreak_test_\(UUID().uuidString)"
    do {
        try "test".write(toFile: testPath, atomically: true, encoding: .utf8)
        try FileManager.default.removeItem(atPath: testPath)
        return true // Should not be able to write here
    } catch { /* Expected on non-jailbroken device */ }

    // 3. Check for suspicious URL schemes
    if let url = URL(string: "cydia://package/com.test"),
       UIApplication.shared.canOpenURL(url) { return true }

    // 4. Check dyld for injected libraries
    let count = _dyld_image_count()
    for i in 0..<count {
        if let name = _dyld_get_image_name(i) {
            let lib = String(cString: name)
            if lib.contains("MobileSubstrate") || lib.contains("cycript") ||
               lib.contains("frida") || lib.contains("SSLKillSwitch") {
                return true
            }
        }
    }

    return false
}
```

**On detection**: Zeroize all keys → show security warning → refuse to operate.

> **⚠️ Detection Hierarchy**: File-path checks above are trivially bypassed by
> modern jailbreak tools (e.g., rootless jailbreaks, path-hiding tweaks). The
> detection strategy must be **layered**, with platform attestation as the
> **primary** mechanism:
>
> | Priority | Mechanism | Reliability |
> |---|---|---|
> | **Primary** | **Apple App Attest** (`DCAppAttestService`) — hardware-backed attestation that the app is unmodified on a genuine device | High (hardware-rooted) |
> | **Primary** | **Apple DeviceCheck** — server-side device state tracking | High |
> | Secondary | `UIScreen.capturedDidChangeNotification` + dyld checks | Medium (bypassable) |
> | Tertiary | File-path checks (Cydia, substrate, etc.) | Low (easily spoofed) |
>
> **App Attest flow**: At first launch, generate an attestation key via
> `DCAppAttestService.generateKey()`, attest it with Apple's servers, and send
> the attestation object to our server for validation. On subsequent launches,
> use `generateAssertion()` to prove device integrity. This catches jailbreaks
> that hide filesystem artifacts.

---

## 3. Android Hardening

### 3.1 Android Keystore Configuration

```kotlin
// Identity key wrapping key — StrongBox backed
val keyGenSpec = KeyGenParameterSpec.Builder(
    "dow_tsm_master_key",
    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
).apply {
    setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    setKeySize(256)
    setIsStrongBoxBacked(true)              // Hardware security module
    setUserAuthenticationRequired(true)
    setUserAuthenticationParameters(
        0,                                   // Require auth every time
        KeyProperties.AUTH_BIOMETRIC_STRONG
    )
    setInvalidatedByBiometricEnrollment(true)
    setUnlockedDeviceRequired(true)
}.build()

val keyGenerator = KeyGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"
)
keyGenerator.init(keyGenSpec)
val masterKey = keyGenerator.generateKey()
```

### 3.2 Encrypted Shared Preferences

```kotlin
// For small config values — NOT for keys or messages
val masterKeyAlias = MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC)
val sharedPrefs = EncryptedSharedPreferences.create(
    "dow_tsm_prefs",
    masterKeyAlias,
    context,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
)
```

### 3.3 Root Detection

```kotlin
fun isDeviceCompromised(context: Context): Boolean {
    // 1. Check for su binary
    val suPaths = listOf(
        "/system/app/Superuser.apk", "/sbin/su", "/system/bin/su",
        "/system/xbin/su", "/data/local/xbin/su", "/data/local/bin/su",
        "/system/sd/xbin/su", "/system/bin/failsafe/su",
        "/data/local/su", "/su/bin/su"
    )
    if (suPaths.any { File(it).exists() }) return true

    // 2. Check build tags
    if (Build.TAGS?.contains("test-keys") == true) return true

    // 3. Check for dangerous apps
    val dangerousApps = listOf(
        "com.topjohnwu.magisk", "eu.chainfire.supersu",
        "com.koushikdutta.superuser", "com.thirdparty.superuser"
    )
    val pm = context.packageManager
    for (pkg in dangerousApps) {
        try { pm.getPackageInfo(pkg, 0); return true }
        catch (_: PackageManager.NameNotFoundException) { /* OK */ }
    }

    // 4. Check if ADB is enabled
    if (Settings.Secure.getInt(
            context.contentResolver,
            Settings.Secure.ADB_ENABLED, 0
        ) == 1) return true

    // 5. Play Integrity API attestation (PRIMARY mechanism — see note below)
    // (Async — checked separately at startup)

    return false
}

// ⚠️ Detection Hierarchy for Android:
// File-path and package checks above are trivially bypassed by Magisk Hide,
// Zygisk, and similar tools. The detection strategy must be layered:
//
// | Priority | Mechanism                                    | Reliability          |
// |----------|----------------------------------------------|----------------------|
// | Primary  | Google Play Integrity API (device verdict)   | High (server-side)   |
// | Primary  | Key Attestation (hardware-backed cert chain) | High (hardware-rooted)|
// | Secondary| Build tags, ADB, package checks              | Medium (bypassable)  |
// | Tertiary | su binary path checks                        | Low (easily spoofed) |
//
// Play Integrity flow: Request integrity token at app launch → send to our
// server → server calls Google's API to verify device verdict includes
// MEETS_STRONG_INTEGRITY (boot verified, Play Protect on, genuine device).
//
// Key Attestation flow: Generate a key in StrongBox with attestation challenge
// from our server → extract attestation certificate chain → server validates
// chain roots to Google's root CA and verifies security level, boot state,
// and patch level from the attestation extension.
```

### 3.4 FLAG_SECURE for Screenshots

```kotlin
// In every Activity
override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.setFlags(
        WindowManager.LayoutParams.FLAG_SECURE,
        WindowManager.LayoutParams.FLAG_SECURE
    )
}

// In Compose
@Composable
fun SecureScreen(content: @Composable () -> Unit) {
    val view = LocalView.current
    DisposableEffect(Unit) {
        val window = (view.context as? Activity)?.window
        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        onDispose {
            window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
    content()
}
```

### 3.5 Full-Disk Encryption Verification

```kotlin
fun verifyEncryption(context: Context): Boolean {
    val dm = context.getSystemService(Context.DEVICE_POLICY_SERVICE)
        as DevicePolicyManager
    val encryptionStatus = dm.storageEncryptionStatus
    return encryptionStatus == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
           encryptionStatus == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER
}
// If false → refuse to run; display "Device encryption required" message
```

### 3.6 Backup Prevention

```xml
<!-- AndroidManifest.xml -->
<application
    android:allowBackup="false"
    android:fullBackupContent="false"
    android:dataExtractionRules="@xml/data_extraction_rules">
</application>
```

```xml
<!-- res/xml/data_extraction_rules.xml -->
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="root" />
        <exclude domain="file" />
        <exclude domain="database" />
        <exclude domain="sharedpref" />
    </cloud-backup>
    <device-transfer>
        <exclude domain="root" />
        <exclude domain="file" />
        <exclude domain="database" />
        <exclude domain="sharedpref" />
    </device-transfer>
</data-extraction-rules>
```

---

## 4. CAC/PIV Integration

### 4.1 iOS: CryptoTokenKit

```swift
import CryptoTokenKit

class CACService {
    private var tokenWatcher: TKTokenWatcher?

    func startWatching() {
        tokenWatcher = TKTokenWatcher { [weak self] tokenID in
            // Card inserted — new token available
            self?.handleCardInsertion(tokenID: tokenID)
        }
    }

    func authenticate(pin: String) async throws -> X509Certificate {
        // 1. Get token
        guard let token = TKToken(tokenDriver: .init(), instanceID: tokenID)
        else { throw CACError.noCard }

        // 2. Authenticate with PIN
        try await token.authenticate(with: pin)

        // 3. Read authentication certificate
        let certData = try await readCertificate(token: token,
            objectID: PIV_AUTH_CERT_OID)

        // 4. Validate certificate chain
        let cert = try X509Certificate(der: certData)
        try await validateChain(cert, trustedRoots: dodRootCAs)

        // 5. Check OCSP
        try await checkOCSP(cert)

        return cert
    }

    func sign(data: Data, withPIN pin: String) async throws -> Data {
        // Use the PIV authentication key on the card to sign
        // The private key never leaves the card
        let token = try await getAuthenticatedToken(pin: pin)
        let key = try await token.key(for: PIV_AUTH_KEY_OID)
        return try await key.sign(data, algorithm: .ecdsaP384SHA384)
    }
}
```

### 4.2 Android: SmartCardIO / OMAPI

```kotlin
class CACService(private val context: Context) {
    private var seService: SEService? = null

    // For USB smart card readers
    fun initUSBReader() {
        val usbManager = context.getSystemService(Context.USB_SERVICE)
            as UsbManager
        // CCID interface detection for USB smart card readers
    }

    // For NFC-based PIV
    fun initNFC(tag: Tag) {
        val isoDep = IsoDep.get(tag) ?: throw CACError.NotPIV
        isoDep.connect()
        isoDep.timeout = 10_000 // 10 seconds for PIV operations

        // Select PIV application
        val selectPIV = byteArrayOf(
            0x00, 0xA4.toByte(), 0x04, 0x00,
            0x05,  // Length
            0xA0.toByte(), 0x00, 0x00, 0x03, 0x08  // PIV AID
        )
        val response = isoDep.transceive(selectPIV)
        verifyResponse(response)
    }

    suspend fun authenticate(pin: String): X509Certificate {
        // 1. Verify PIN
        val verifyPIN = buildVerifyPINCommand(pin)
        val pinResponse = transceive(verifyPIN)
        if (!isSuccess(pinResponse)) throw CACError.InvalidPIN

        // 2. Read authentication certificate (Tag 0x5C = 0x5FC105)
        val certData = readDataObject(PIV_AUTH_CERT_TAG)
        val cert = X509CertificateFactory.parse(certData)

        // 3. Validate chain to DoD Root CA
        validateChain(cert, dodRootCAs)

        // 4. OCSP check
        checkOCSP(cert)

        return cert
    }

    suspend fun sign(data: ByteArray): ByteArray {
        // GENERAL AUTHENTICATE command for PIV
        // Key reference: 0x9A (PIV Authentication)
        // Algorithm: ECDSA P-384
        val command = buildGeneralAuthenticateCommand(
            keyRef = 0x9A,
            algorithm = PIV_ALG_ECC_P384,
            data = sha384(data)
        )
        return transceive(command)
    }
}
```

### 4.3 CAC Removal Behavior

| Event | iOS Action | Android Action |
|---|---|---|
| CAC removed | `TKTokenWatcher` callback → immediate session termination | USB disconnect / NFC field loss → session termination |
| App backgrounded | Start 5-min timer → require re-auth | Same |
| Screen locked | Session suspended → require CAC + biometric on unlock | Same |
| CAC PIN locked (3 failures) | Display "CAC locked" → direct to security office | Same |

### 4.4 PIN Retry Counter Handling

The PIV specification (NIST SP 800-73-4) defines a PIN retry counter that
decrements on each failed attempt and resets on success. The app **must** track
and display remaining attempts to prevent accidental lockout.

```
PIN Retry Flow:
1. Before PIN entry: Read retry counter via GET DATA (Tag 0x5FC107)
2. Display: "X attempts remaining" (where X = retry counter value)
3. On failed PIN:
   a. Decrement displayed counter
   b. If counter == 1: Show WARNING — "Last attempt before card locks"
   c. If counter == 0: Card is locked — see recovery below
4. On successful PIN: Counter resets to max (typically 3)

Card-Blocked Recovery:
1. App displays: "Your CAC PIN is locked after too many failed attempts"
2. App provides instructions:
   a. "Visit your nearest RAPIDS/ID card office with government-issued photo ID"
   b. "Your security officer can also unlock via a PUK (PIN Unblocking Key)
      if your organization provisions PUKs"
3. App logs: AUTH_FAILURE event with reason "PIN_LOCKED"
4. App enters LOCKED state — no operations permitted until CAC re-authenticated
5. If PUK is available (organization-dependent):
   a. RESET RETRY COUNTER APDU (0x00 0x2C) with PUK
   b. User sets new PIN
   c. App re-authenticates normally
6. All local data remains encrypted and intact — no data loss on PIN lockout
```

---

## 5. Biometric Authentication

### 5.1 Usage Context

Biometrics are used as a **convenience unlock** after initial CAC authentication,
not as a replacement for CAC.

> **⚠️ Crypto-Binding Requirement**: Biometric authentication **must** be tied to
> platform keychain/keystore access control — not implemented as a UI-only gate.
> A UI-only biometric check (show prompt → if success, proceed) can be bypassed
> by a modified app binary. Instead:
>
> - **iOS**: Keys stored with `SecAccessControlCreateWithFlags(.biometryCurrentSet)`
>   — the Secure Enclave refuses to release the key without a successful biometric
>   match. See §2.2 Keychain Configuration above (already correctly implemented).
> - **Android**: Keys stored with `setUserAuthenticationRequired(true)` and
>   `AUTH_BIOMETRIC_STRONG` — the Keystore refuses to release the key without
>   biometric authentication via `BiometricPrompt.CryptoObject`. See §3.1 above.
>
> The biometric implementations in §5.2 and §5.3 below are **wrappers** around
> these platform-enforced access controls, not standalone UI gates.

Usage context:

```
First launch / session start:  CAC + PIN (mandatory)
Subsequent unlocks:            Biometric OR CAC + PIN
After 12h absolute timeout:    CAC + PIN (mandatory)
After CAC removal:             CAC + PIN (mandatory)
```

### 5.2 iOS Implementation

```swift
func authenticateWithBiometric() async throws {
    let context = LAContext()
    context.localizedReason = "Unlock DoW Messenger"
    context.localizedCancelTitle = "Use CAC"

    // Only allow current biometric set — if user adds new fingerprint,
    // biometric auth is invalidated (must re-auth with CAC)
    let policy: LAPolicy = .deviceOwnerAuthenticationWithBiometrics

    guard context.canEvaluatePolicy(policy, error: nil) else {
        throw AuthError.biometricUnavailable
    }

    let success = try await context.evaluatePolicy(
        policy,
        localizedReason: "Authenticate to access messages"
    )

    if !success { throw AuthError.biometricFailed }
}
```

### 5.3 Android Implementation

```kotlin
suspend fun authenticateWithBiometric(activity: FragmentActivity): Boolean {
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle("Unlock DoW Messenger")
        .setSubtitle("Authenticate to access messages")
        .setNegativeButtonText("Use CAC")
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .setConfirmationRequired(true)
        .build()

    return suspendCancellableCoroutine { cont ->
        val prompt = BiometricPrompt(activity, executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(
                    result: BiometricPrompt.AuthenticationResult
                ) { cont.resume(true) }

                override fun onAuthenticationFailed() {
                    cont.resume(false)
                }

                override fun onAuthenticationError(
                    errorCode: Int, errString: CharSequence
                ) { cont.resume(false) }
            }
        )
        prompt.authenticate(promptInfo)
    }
}
```

---

## 6. Data Protection

### 6.1 At-Rest Encryption Layers

```
Layer 1: Platform full-disk encryption (iOS/Android default)
Layer 2: Application database encryption — AES-256-GCM page-level encryption
         via dow-tsm-crypto (FIPS-validated module, NOT SQLCipher)
Layer 3: Individual key wrapping via TEE/SE-backed AES key
Layer 4: Sensitive fields additionally encrypted in DB columns
```

> **Why not SQLCipher?** SQLCipher uses AES-256-CBC (not GCM) with PBKDF2 key
> derivation. It is not FIPS 140-3 validated and introduces a separate
> cryptographic implementation outside the `dow-tsm-crypto` module boundary.
> Instead, we use `rusqlite` with raw SQLite and implement page-level
> AES-256-GCM encryption in `dow-tsm-crypto`, keeping all cryptographic
> operations within the FIPS module boundary. The database encryption key is
> derived via HKDF-SHA-384 from the TEE/SE-protected storage master key.

### 6.2 Secure Delete

| Data Type | Delete Method |
|---|---|
| Cryptographic keys | `zeroize` (Rust) → overwrite with zeros before dealloc |
| Message content | DB DELETE + page re-encryption (freed pages contain no plaintext due to page-level AES-256-GCM) |
| Attachments | Overwrite file with random bytes → delete |
| Session state | Zeroize serialized state → delete DB row |
| Entire app data | Remote wipe: delete database encryption key from TEE/SE → all data unrecoverable |

### 6.3 Disappearing Messages

```
Implementation:
1. Sender sets expire_timer in ContentMessage
2. Timer starts on recipient's READ receipt (not delivery)
3. On expiry:
   a. Delete message content from local DB
   b. Delete any cached attachment files
   c. Replace with "[Message expired]" tombstone
   d. Tombstone retained for 24h for UI consistency, then deleted
4. Both sender and recipient enforce timer independently
5. Timer is advisory — a compromised client could ignore it
   (documented limitation; mitigated by MDM app integrity checks)
```

### 6.4 Memory Protection

```rust
// In dow-tsm-crypto — all key types implement Zeroize
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MessageKey([u8; 48]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AesKey([u8; 32]);

// Prevent key material from being swapped to disk
#[cfg(unix)]
fn lock_memory(ptr: *const u8, len: usize) {
    unsafe { libc::mlock(ptr as *const _, len); }
}

// Panic handler — emergency zeroization
pub fn set_panic_hook() {
    std::panic::set_hook(Box::new(|_| {
        // Zeroize all active session states
        GLOBAL_SESSION_MANAGER.lock().zeroize_all();
        // Abort — do not unwind (prevents key material in stack traces)
        std::process::abort();
    }));
}
```

---

## 7. Push Notifications

### 7.1 Silent Push Design

See [04-ARCHITECTURE.md](04-ARCHITECTURE.md) §7 for server-side architecture.

| Property | Value |
|---|---|
| Content in push | **None** — silent/data-only push |
| Purpose | Wake app to fetch messages over encrypted channel |
| Fallback | Periodic background fetch (iOS) / WorkManager (Android) |

### 7.2 iOS Push Handling

```swift
// AppDelegate
func application(_ application: UIApplication,
                 didReceiveRemoteNotification userInfo: [AnyHashable: Any],
                 fetchCompletionHandler completionHandler:
                     @escaping (UIBackgroundFetchResult) -> Void) {
    // Silent push received — fetch messages
    Task {
        do {
            let newMessages = try await MessageService.shared.fetchPending()
            if newMessages > 0 {
                // Create local notification with decrypted content
                await showLocalNotification(count: newMessages)
                completionHandler(.newData)
            } else {
                completionHandler(.noData)
            }
        } catch {
            completionHandler(.failed)
        }
    }
}

// Local notification — content generated on device
func showLocalNotification(count: Int) async {
    let content = UNMutableNotificationContent()
    content.title = "DoW Messenger"
    content.body = "\(count) new message(s)"  // Generic — no sender/content
    content.sound = .default
    // No message content in notification — just count
    let request = UNNotificationRequest(
        identifier: UUID().uuidString,
        content: content, trigger: nil
    )
    try? await UNUserNotificationCenter.current().add(request)
}
```

### 7.3 Android Push Handling

```kotlin
class PushService : FirebaseMessagingService() {
    override fun onMessageReceived(remoteMessage: RemoteMessage) {
        // Data-only message — no notification payload
        if (remoteMessage.data["signal"] == "new_message") {
            // Fetch messages in background
            CoroutineScope(Dispatchers.IO).launch {
                try {
                    val count = MessageRepository.fetchPending()
                    if (count > 0) {
                        showNotification(count)
                    }
                } catch (e: Exception) {
                    // Schedule retry via WorkManager
                    scheduleRetry()
                }
            }
        }
    }

    private fun showNotification(count: Int) {
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("DoW Messenger")
            .setContentText("$count new message(s)")
            .setSmallIcon(R.drawable.ic_notification)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET) // Hide on lock screen
            .build()
        NotificationManagerCompat.from(this).notify(NOTIFICATION_ID, notification)
    }
}
```

---

## 8. MDM Integration

### 8.1 Managed App Configuration

| Config Key | Type | Description | Default |
|---|---|---|---|
| `server_url` | String | Server endpoint URL | Required |
| `ocsp_url` | String | OCSP responder URL | DoD default |
| `idle_timeout_minutes` | Int | Session idle timeout | 15 |
| `absolute_timeout_hours` | Int | Absolute session timeout | 12 |
| `disappearing_default_seconds` | Int | Default disappearing timer | 0 (disabled) |
| `allow_screenshots` | Bool | Allow screenshots (for debugging) | false |
| `max_attachment_mb` | Int | Max attachment size | 100 |
| `require_biometric` | Bool | Require biometric for unlock | true |
| `allowed_networks` | [String] | Allowed WiFi SSIDs | [] (any) |
| `remote_wipe_enabled` | Bool | Allow remote wipe command | true |

### 8.2 Remote Wipe

```
MDM sends wipe command → App receives via MDM framework
    → Delete SQLCipher database key from keychain/keystore
    → Delete all files in app sandbox
    → Zeroize any in-memory keys
    → Deregister device from server
    → Display "Device wiped by administrator"
```

### 8.3 Compliance Checks (App Launch)

```
On every app launch:
1. ✓ Device encryption enabled?
2. ✓ Device not jailbroken/rooted?
3. ✓ OS version meets minimum?
4. ✓ MDM profile installed?
5. ✓ App integrity verified? (code signature / Play Integrity)
6. ✓ Debugger not attached?
7. ✓ No screen recording active?
8. ✓ Network allowed? (if restricted by MDM)

If ANY check fails → refuse to operate → show specific error
```

---

## 9. App Lifecycle Security

### 9.1 State Transitions

```
┌──────────┐
│  LAUNCH  │
└────┬─────┘
     │ Compliance checks pass
     ▼
┌──────────┐
│  LOCKED  │ ◀──── Background > 5 min
└────┬─────┘ ◀──── CAC removed
     │ CAC + PIN (or biometric if session active)
     ▼
┌──────────┐
│ UNLOCKED │ ──── Active use
└────┬─────┘
     │ Background / screen lock
     ▼
┌──────────────┐
│ BACKGROUNDED │ ──── 5 min timer starts
└──────────────┘
     │ Timer expires OR CAC removed
     ▼
┌──────────┐
│  LOCKED  │
└──────────┘
```

### 9.2 Background Behavior

| Event | Action |
|---|---|
| App enters background | Start 5-min lock timer; overlay blur on app snapshot |
| App snapshot (task switcher) | Show blank/branded screen (no message content) |
| Background fetch | Allowed for silent push message fetch only |
| App terminated by OS | Session state persisted; require re-auth on relaunch |
| Memory pressure | Zeroize cached decrypted messages first |

### 9.3 App Snapshot Protection

```swift
// iOS — Replace app snapshot with blank screen
func sceneWillResignActive(_ scene: UIScene) {
    let blurView = UIVisualEffectView(effect: UIBlurEffect(style: .dark))
    blurView.tag = 999
    blurView.frame = UIScreen.main.bounds
    window?.addSubview(blurView)
}

func sceneDidBecomeActive(_ scene: UIScene) {
    window?.viewWithTag(999)?.removeFromSuperview()
}
```

```kotlin
// Android — FLAG_SECURE handles this automatically
// Also: custom recent apps thumbnail
override fun onPause() {
    super.onPause()
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
}
```

---

## 10. Anti-Tampering & Integrity

### 10.1 Code Signing Verification

| Platform | Mechanism |
|---|---|
| iOS | App Store / Enterprise distribution code signing; `SecCodeCheckValidity` |
| Android | APK signature verification; Play Integrity API |

### 10.2 Runtime Integrity Checks

```
Every 60 seconds while app is active:
1. Verify no debugger attached (ptrace / sysctl check)
2. Verify code signature integrity
3. Verify Rust library hash matches expected value
4. Check for hooking frameworks (Frida, Substrate)
5. Verify system libraries not tampered (dladdr checks)

On failure: Zeroize keys → terminate app
```

### 10.3 Certificate Pinning

```swift
// Pin server certificate public key
let pinnedHashes: Set<String> = [
    "sha384/AAAAAA...",  // Primary server cert
    "sha384/BBBBBB...",  // Backup server cert
    "sha384/CCCCCC...",  // Disaster recovery cert
]

// Implement URLSessionDelegate for pinning
func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    guard let serverTrust = challenge.protectionSpace.serverTrust,
          let cert = SecTrustGetCertificateAtIndex(serverTrust, 0) else {
        completionHandler(.cancelAuthenticationChallenge, nil)
        return
    }

    let serverHash = sha384(SecCertificateCopyPublicKey(cert))
    if pinnedHashes.contains(serverHash) {
        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    } else {
        completionHandler(.cancelAuthenticationChallenge, nil)
    }
}
```

---

## 11. Accessibility & Usability

### 11.1 Security vs. Usability Balance

| Feature | Security Measure | Usability Accommodation |
|---|---|---|
| Authentication | CAC + PIN required | Biometric unlock after initial auth |
| Auto-lock | 5 min idle timeout | Configurable 5-15 min via MDM |
| Screenshots | Blocked by default | MDM can enable for training/debug |
| Copy/paste | Disabled for messages | Enabled for non-sensitive fields (settings) |
| Notifications | No content on lock screen | Message count shown; content after unlock |

### 11.2 Offline Capability

| Feature | Offline Behavior |
|---|---|
| Read messages | ✅ All decrypted messages available in local DB |
| Compose messages | ✅ Queued locally, sent on reconnect |
| View contacts | ✅ Cached locally |
| Send attachments | ✅ Encrypted and queued; uploaded on reconnect |
| New conversations | ⚠️ Requires prekey fetch — queued until online |
| CAC authentication | ✅ Local cert validation (OCSP cached for 24h) |

---

## 12. Platform-Specific Testing

### 12.1 Test Matrix

| Test Category | iOS | Android |
|---|---|---|
| CAC/PIV auth flow | CryptoTokenKit mock + physical reader | NFC mock + physical reader |
| Biometric auth | LAContext mock + device testing | BiometricPrompt mock + device |
| Jailbreak/root detection | Jailbroken test device | Rooted test device (Magisk) |
| Screenshot prevention | Screen recording test | `FLAG_SECURE` verification |
| Background behavior | Background task testing | WorkManager testing |
| Push notifications | APNs sandbox | FCM test messages |
| MDM integration | TestFlight + MDM profile | Managed Google Play |
| Memory pressure | Xcode memory debugger | Android Profiler |
| Keychain/Keystore | Unit tests + device tests | Instrumented tests |
| Network conditions | Network Link Conditioner | Android emulator throttling |

### 12.2 Security Testing

| Test | Tool | Frequency |
|---|---|---|
| Static analysis | SwiftLint + Detekt + Clippy | Every build |
| Dependency audit | `cargo-deny`, `cargo-vet` | Every build |
| Binary analysis | MobSF, objection | Monthly |
| Penetration testing | Manual + automated | Quarterly |
| Fuzzing | `cargo-fuzz` on crypto + protocol | Continuous |
| STIG compliance scan | DISA SCC tool | Before each release |

---

*End of 05-MOBILE.md — Continue to [06-IMPLEMENTATION.md](06-IMPLEMENTATION.md)*