/*
 * UNIVERSAL ANDROID DYNAMIC SECURITY OBSERVER — Zero-FP Active Proof Agent
 * Frida 17+ | Rooted & Emulator Universal | Strict Proof-Based Telemetry
 *
 * Emits single-line JSON events prefixed with `@@ADA@@` so `frida-inject`
 * streams structured telemetry cleanly to the Rust host over `adb`.
 */

'use strict';

const DEFAULT_CONFIG = {
    sessionId: '',
    labUnpin: false,
    stackTraces: true,
    maxStackDepth: 14,
    dedupeFirstN: 5,
    dedupeCooldownMs: 3000,
    outputMode: 'jsonl', // 'jsonl' (@@ADA@@ stdout for frida-inject) | 'frida-rpc'
};

const CONFIG = Object.assign(
    {},
    DEFAULT_CONFIG,
    (typeof globalThis !== 'undefined' && globalThis.__ADA_CONFIG__) ? globalThis.__ADA_CONFIG__ : {}
);
if (typeof globalThis !== 'undefined' && !globalThis.__ADA_CONFIG__ && typeof send === 'function') {
    CONFIG.outputMode = 'frida-rpc';
}

const SESSION_ID = (CONFIG.sessionId && String(CONFIG.sessionId).trim())
    ? String(CONFIG.sessionId).trim()
    : `sess-${Date.now()}-${Math.floor(Math.random() * 0xFFFFFF).toString(16).padStart(6, '0')}`;

let TARGET_PACKAGE = '';
let TARGET_PID = null;
let EVENT_SEQ = 0;

// Self-signed dummy X.509 DER certificate (CN=ada-untrusted-probe.invalid) used strictly
// inside try/catch to actively test whether a custom X509TrustManager accepts untrusted certs.
const PROBE_CERT_B64 =
    'MIIByDCCATGgAwIBAgIJAM+d4A8zqZ1pMA0GCSqGSIb3DQEBCwUAMCYxJDAiBgNVBAMTG2FkYS11bnRy' +
    'dXN0ZWQtcHJvYmUuaW52YWxpZDAeFw0yNTAxMDEwMDAwMDBaFw0zNTAxMDEwMDAwMDBaMCYxJDAiBgNV' +
    'BAMTG2FkYS11bnRydXN0ZWQtcHJvYmUuaW52YWxpZDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA' +
    'vnwLmEqQwJWa2B7hNKsVXyIi/tVCf9uVUAk1bHLkMwqI9+Hpn2sMzFoUpPUHDsW39uyZjUW3qDF/76l' +
    'kCNw2CfDS5flObWkCYd7rXdnMlSQYxFyHcBhX7S1vK/1ihDqJ92ZCcq7EJahh9ArkX/9g3CU7kWvum' +
    'lt9IhuvnC1H7PECAwEAATANBgkqhkiG9w0BAQsFAAOBgQBNSh0xPEyK4CI5xggA1ZUIq/I1Di5AXgD2' +
    '8+r+pb9nwPlFbKSS/HkkhhCV76yeWOURKBTlFZlcm5R0T7Ozc3gdB+BS7WasJqRwau+/O4ZfYKE+ub' +
    'uqxGQ70inoXFf3mIF2CYXcx2lqoEVzRh/cD7IJyPsvYkWxUuhcmJVFts7Fdw==';

const FRAMEWORK_PREFIXES = [
    'android.', 'androidx.', 'com.android.', 'dalvik.', 'java.', 'javax.',
    'sun.', 'libcore.', 'kotlin.', 'kotlinx.', 'org.json.', 'org.xml.',
    'org.apache.', 'com.google.android.gms.', 'com.google.firebase.',
];

const HOOK_STATUS = new Map(); // hookName -> { hook, subsystem, status, executionCount, reason }
const DEDUPE_STATE = new Map();
const SUPPRESSED_THROTTLE_COUNTS = new Map();
const WEBVIEW_STATE = new Map(); // wvHash -> { interfaces: Set<string>, untrustedUrl: string|null }
const ENCRYPTED_PREF_FILES = new Set();

function nowIso() {
    return new Date().toISOString();
}

function recordHook(name, subsystem, status, reason) {
    const existing = HOOK_STATUS.get(name);
    if (existing && status === 'EXECUTED') {
        existing.status = 'EXECUTED';
        existing.executionCount += 1;
        return;
    }
    const entry = {
        hook: name,
        subsystem: subsystem || 'general',
        status: status || 'INSTALLED',
        executionCount: status === 'EXECUTED' ? 1 : 0,
        reason: reason || null,
    };
    HOOK_STATUS.set(name, entry);
    emitRaw('HOOK', status === 'FAILED' ? 'HOOK_FAILED' : status === 'SKIPPED' ? 'HOOK_SKIPPED' : 'HOOK_INSTALLED', {
        hook: entry.hook,
        subsystem: entry.subsystem,
        status: entry.status,
        executionCount: entry.executionCount,
        reason: entry.reason,
    }, null);
}

function markHookExecuted(hookName, subsystem) {
    const prev = HOOK_STATUS.get(hookName);
    if (!prev) {
        recordHook(hookName, subsystem, 'EXECUTED', null);
    } else {
        prev.status = 'EXECUTED';
        prev.executionCount += 1;
    }
}

let _cachedThreadClass = null;
const MAX_DEDUPE_ENTRIES = 2048;

function sanitizeSql(sql) {
    return String(sql || '')
        .replace(/'(?:''|[^'])*'/g, '?')
        .replace(/\b\d+(?:\.\d+)?\b/g, '?')
        .slice(0, 140);
}

function summarizeOpaqueValue(val) {
    const s = val ? String(val) : '';
    if (!s) return { len: 0, class: 'empty', preview: '' };
    const hasAlpha = /[A-Za-z]/.test(s);
    const hasDigit = /\d/.test(s);
    const hasSym = /[^A-Za-z0-9]/.test(s);
    const cls = hasAlpha && hasDigit && hasSym ? 'mixed'
        : hasAlpha && hasDigit ? 'alnum'
        : hasDigit ? 'numeric'
        : hasAlpha ? 'alpha' : 'symbol';
    let h = 2166136261;
    for (let i = 0; i < s.length; i++) {
        h ^= s.charCodeAt(i);
        h = Math.imul(h, 16777619) >>> 0;
    }
    return { len: s.length, class: cls, preview: `[len=${s.length},cls=${cls},h=${h.toString(16)}]` };
}

function getStackInfo() {
    if (!CONFIG.stackTraces || typeof Java === 'undefined' || !Java.available) {
        return { stack: null, frames: [], truncated: false };
    }
    try {
        if (!_cachedThreadClass) {
            _cachedThreadClass = Java.use('java.lang.Thread');
        }
        const elems = _cachedThreadClass.currentThread().getStackTrace();
        const frames = [];
        const max = Math.max(4, CONFIG.maxStackDepth || 14);
        let truncated = false;
        for (let i = 0; i < elems.length; i++) {
            const s = String(elems[i].toString());
            if (s.startsWith('dalvik.system.VMStack.') || s.startsWith('java.lang.Thread.getStackTrace')) {
                continue;
            }
            if (frames.length < max) {
                frames.push(s);
            } else {
                truncated = true;
                break;
            }
        }
        return {
            stack: frames.length > 0 ? frames.join(' | ') : null,
            frames,
            truncated,
        };
    } catch (_) {
        return { stack: null, frames: [], truncated: false };
    }
}

function isPureFrameworkStack(frames) {
    if (!frames || frames.length === 0) return false;
    for (let i = 0; i < frames.length; i++) {
        const f = frames[i];
        if (TARGET_PACKAGE && f.startsWith(TARGET_PACKAGE + '.')) {
            return false;
        }
        let isFw = false;
        for (let j = 0; j < FRAMEWORK_PREFIXES.length; j++) {
            if (f.startsWith(FRAMEWORK_PREFIXES[j])) {
                isFw = true;
                break;
            }
        }
        if (!isFw) return false;
    }
    return true;
}

function emitRaw(category, event, fields, stackInfo) {
    EVENT_SEQ += 1;
    const msg = {
        schema_version: '1.0',
        session_id: SESSION_ID,
        seq: EVENT_SEQ,
        timestamp: nowIso(),
        pid: Process.id || TARGET_PID,
        tid: Process.getCurrentThreadId(),
        process_name: TARGET_PACKAGE || null,
        category,
        event,
        fields: fields || {},
        stack: stackInfo ? stackInfo.stack : null,
        stack_truncated: stackInfo ? Boolean(stackInfo.truncated) : false,
    };
    if (CONFIG.outputMode === 'frida-rpc' && typeof send === 'function') {
        send(msg);
    } else {
        console.log('@@ADA@@' + JSON.stringify(msg));
    }
}

function emit(category, event, fields, opts) {
    opts = opts || {};
    const dedupeKey = opts.dedupeKey;
    if (dedupeKey) {
        const key = `${category}:${event}:${dedupeKey}`;
        const now = Date.now();
        const st = DEDUPE_STATE.get(key) || { count: 0, lastEmitTs: 0 };
        st.count += 1;
        if (DEDUPE_STATE.size >= MAX_DEDUPE_ENTRIES) {
            const firstKey = DEDUPE_STATE.keys().next().value;
            if (firstKey !== undefined) DEDUPE_STATE.delete(firstKey);
        }
        if (st.count > CONFIG.dedupeFirstN && (now - st.lastEmitTs) < CONFIG.dedupeCooldownMs) {
            DEDUPE_STATE.set(key, st);
            if (SUPPRESSED_THROTTLE_COUNTS.size < MAX_DEDUPE_ENTRIES || SUPPRESSED_THROTTLE_COUNTS.has(key)) {
                SUPPRESSED_THROTTLE_COUNTS.set(key, (SUPPRESSED_THROTTLE_COUNTS.get(key) || 0) + 1);
            }
            return;
        }
        st.lastEmitTs = now;
        DEDUPE_STATE.set(key, st);
    }

    if (opts.hookName) {
        markHookExecuted(opts.hookName, opts.subsystem || category.toLowerCase());
    }
    const stackInfo = opts.stackInfo !== undefined ? opts.stackInfo : (opts.captureStack ? getStackInfo() : null);
    emitRaw(category, event, fields, stackInfo);
}

function safeInstall(hookName, subsystem, fn) {
    try {
        fn();
        if (!HOOK_STATUS.has(hookName)) {
            recordHook(hookName, subsystem, 'INSTALLED', null);
        }
    } catch (e) {
        recordHook(hookName, subsystem, 'SKIPPED', String((e && e.message) || e).slice(0, 160));
    }
}

function bytesToHexAndStats(arr) {
    if (!arr) return { hex: '', allZero: false, allPrintableAscii: false, allSameByte: false, len: 0 };
    const n = arr.length;
    if (n === 0) return { hex: '', allZero: false, allPrintableAscii: false, allSameByte: false, len: 0 };
    let allZero = true;
    let allAscii = true;
    let allSame = true;
    const firstByte = arr[0] & 0xff;
    // Fast FNV-1a 64-bit hex fingerprint in JS (no plaintext secret leaves the process)
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < n; i++) {
        const b = arr[i] & 0xff;
        if (b !== 0) allZero = false;
        if (b < 0x20 || b > 0x7e) allAscii = false;
        if (b !== firstByte) allSame = false;
        h1 ^= b;
        h1 = Math.imul(h1, 0x01000193) >>> 0;
        h2 ^= (b + i) & 0xff;
        h2 = Math.imul(h2, 0x01000193) >>> 0;
    }
    const fp = ('00000000' + h1.toString(16)).slice(-8) + ('00000000' + h2.toString(16)).slice(-8);
    return { hex: fp, allZero, allPrintableAscii: allAscii, allSameByte: allSame, len: n };
}

function maskSecret(val) {
    const s = String(val || '');
    if (s.length <= 8) return '[REDACTED]';
    return `${s.slice(0, 4)}...[REDACTED:${s.length}ch]`;
}

function detectConcreteSecret(val) {
    if (!val || typeof val !== 'string') return null;
    if (val.length < 16) return null;
    if (/eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(val)) return 'JWT_TOKEN';
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(val)) return 'PEM_PRIVATE_KEY';
    if (/\b(AKIA|ASIA)[0-9A-Z]{16}\b/.test(val)) return 'AWS_ACCESS_KEY';
    if (/\bAIza[0-9A-Za-z\-_]{35}\b/.test(val)) return 'GCP_API_KEY';
    if (/\bgh[pousr]_[A-Za-z0-9]{30,}\b/.test(val)) return 'GITHUB_TOKEN';
    if (/\bsk_(live|test)_[0-9A-Za-z]{20,}\b/.test(val)) return 'STRIPE_KEY';
    if (/\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b/.test(val)) return 'BEARER_TOKEN';
    return null;
}

function mapVersionFileToMaven(entryName) {
    // e.g. META-INF/androidx.work_work-runtime.version -> androidx.work:work-runtime
    const prefix = 'META-INF/';
    const suffix = '.version';
    if (!entryName.startsWith(prefix) || !entryName.endsWith(suffix)) return null;
    const inner = entryName.slice(prefix.length, entryName.length - suffix.length);
    if (!inner || inner.includes('/')) return null;
    const dotIdx = inner.lastIndexOf('.');
    const sepIdx = dotIdx >= 0 ? inner.indexOf('_', dotIdx) : inner.indexOf('_');
    if (sepIdx <= 0 || sepIdx >= inner.length - 1) return null;
    const group = inner.slice(0, sepIdx);
    const artifact = inner.slice(sepIdx + 1);
    return `${group}:${artifact}`;
}

function readStreamFirstLine(InputStreamReader, BufferedReader, stream) {
    let reader = null;
    try {
        reader = BufferedReader.$new(InputStreamReader.$new(stream));
        const line = reader.readLine();
        return line ? String(line).trim() : null;
    } catch (_) {
        return null;
    } finally {
        try { if (reader) reader.close(); } catch (_) {}
    }
}

function readPomProperties(InputStreamReader, BufferedReader, stream) {
    let reader = null;
    let groupId = null;
    let artifactId = null;
    let version = null;
    try {
        reader = BufferedReader.$new(InputStreamReader.$new(stream));
        for (let i = 0; i < 30; i++) {
            const line = reader.readLine();
            if (line === null) break;
            const s = String(line).trim();
            if (!s || s.startsWith('#')) continue;
            const eq = s.indexOf('=');
            if (eq <= 0) continue;
            const k = s.slice(0, eq).trim();
            const v = s.slice(eq + 1).trim();
            if (k === 'groupId') groupId = v;
            else if (k === 'artifactId') artifactId = v;
            else if (k === 'version') version = v;
        }
    } catch (_) {
        return null;
    } finally {
        try { if (reader) reader.close(); } catch (_) {}
    }
    if (groupId && artifactId && version) {
        return { coord: `${groupId}:${artifactId}`, version };
    }
    return null;
}

function discoverRuntimeEnvironmentAndDeps() {
    safeInstall('Environment & APK Version Discovery', 'discovery', () => {
        const ActivityThread = Java.use('android.app.ActivityThread');
        const app = ActivityThread.currentApplication();
        if (!app) return;

        TARGET_PACKAGE = String(app.getPackageName());
        TARGET_PID = Process.id;

        const appInfo = app.getApplicationInfo();
        const flags = appInfo.flags.value;
        const debuggable = (flags & 0x2) !== 0;
        const allowBackup = (flags & 0x8000) !== 0;

        let cleartextPermitted = null;
        try {
            const Nsp = Java.use('android.security.NetworkSecurityPolicy');
            cleartextPermitted = Boolean(Nsp.getInstance().isCleartextTrafficPermitted());
        } catch (_) {}

        let versionName = null;
        let versionCode = null;
        let minSdkVersion = null;
        let signingCertSha256 = null;
        let signingSubject = null;
        const permissions = [];
        const exportedComponents = { activities: [], services: [], receivers: [], providers: [] };
        try {
            const pm = app.getPackageManager();
            const PackageManager = Java.use('android.content.pm.PackageManager');
            const pkgFlags = PackageManager.GET_ACTIVITIES.value
                | PackageManager.GET_SERVICES.value
                | PackageManager.GET_RECEIVERS.value
                | PackageManager.GET_PROVIDERS.value
                | PackageManager.GET_PERMISSIONS.value
                | (PackageManager.GET_SIGNING_CERTIFICATES ? PackageManager.GET_SIGNING_CERTIFICATES.value : PackageManager.GET_SIGNATURES.value);
            const pinfo = pm.getPackageInfo(TARGET_PACKAGE, pkgFlags);
            if (pinfo.versionName && pinfo.versionName.value) {
                versionName = String(pinfo.versionName.value);
            }
            if (pinfo.getLongVersionCode) {
                versionCode = Number(pinfo.getLongVersionCode());
            } else if (pinfo.versionCode) {
                versionCode = Number(pinfo.versionCode.value);
            }
            if (appInfo.minSdkVersion) {
                minSdkVersion = Number(appInfo.minSdkVersion.value);
            }
            try {
                const reqPerms = pinfo.requestedPermissions ? pinfo.requestedPermissions.value : null;
                if (reqPerms) {
                    const maxP = Math.min(reqPerms.length, 80);
                    for (let i = 0; i < maxP; i++) {
                        const pname = String(reqPerms[i]);
                        let granted = false;
                        try { granted = app.checkSelfPermission(pname) === 0; } catch (_) {}
                        permissions.push({ name: pname, granted });
                    }
                }
            } catch (_) {}
            function collectExported(arr, out) {
                if (!arr) return;
                for (let i = 0; i < arr.length && out.length < 40; i++) {
                    const item = arr[i];
                    if (item && item.exported && item.exported.value) {
                        out.push({
                            name: String(item.name.value),
                            permission: item.permission && item.permission.value ? String(item.permission.value) : null,
                        });
                    }
                }
            }
            try { collectExported(pinfo.activities ? pinfo.activities.value : null, exportedComponents.activities); } catch (_) {}
            try { collectExported(pinfo.services ? pinfo.services.value : null, exportedComponents.services); } catch (_) {}
            try { collectExported(pinfo.receivers ? pinfo.receivers.value : null, exportedComponents.receivers); } catch (_) {}
            try { collectExported(pinfo.providers ? pinfo.providers.value : null, exportedComponents.providers); } catch (_) {}
            try {
                let sigs = null;
                if (pinfo.signingInfo && pinfo.signingInfo.value) {
                    sigs = pinfo.signingInfo.value.getApkContentsSigners();
                } else if (pinfo.signatures && pinfo.signatures.value) {
                    sigs = pinfo.signatures.value;
                }
                if (sigs && sigs.length > 0 && sigs[0]) {
                    const certBytes = sigs[0].toByteArray();
                    const MessageDigest = Java.use('java.security.MessageDigest');
                    const md = MessageDigest.getInstance('SHA-256');
                    const digest = md.digest(certBytes);
                    const hex = [];
                    for (let d = 0; d < digest.length; d++) {
                        hex.push(((digest[d] & 0xff) >>> 0).toString(16).padStart(2, '0'));
                    }
                    signingCertSha256 = hex.join('');
                    const CertificateFactory = Java.use('java.security.cert.CertificateFactory');
                    const ByteArrayInputStream = Java.use('java.io.ByteArrayInputStream');
                    const cf = CertificateFactory.getInstance('X.509');
                    const cert = cf.generateCertificate(ByteArrayInputStream.$new(certBytes));
                    const X509Cert = Java.use('java.security.cert.X509Certificate');
                    signingSubject = String(Java.cast(cert, X509Cert).getSubjectDN().getName());
                }
            } catch (_) {}
        } catch (_) {}

        emitRaw('DISCOVERY', 'ENVIRONMENT_PROBE', {
            package: TARGET_PACKAGE,
            versionName,
            versionCode,
            minSdkVersion,
            targetSdkVersion: Number(appInfo.targetSdkVersion.value),
            uid: appInfo.uid ? Number(appInfo.uid.value) : null,
            dataDir: appInfo.dataDir && appInfo.dataDir.value ? String(appInfo.dataDir.value) : null,
            sourceDir: String(appInfo.sourceDir.value || ''),
            debuggable,
            allowBackup,
            cleartextPermitted,
            signingCertSha256,
            signingSubject,
            permissions,
            exportedComponents,
        }, null);

        if (debuggable) {
            emit('SESSION', 'APP_DEBUGGABLE_PROVEN', {
                package: TARGET_PACKAGE,
                flags,
                note: 'ApplicationInfo.FLAG_DEBUGGABLE is enabled at runtime.',
            }, { hookName: 'Environment & APK Version Discovery', subsystem: 'discovery' });
        }

        // Collect all APK paths (base + splits) without touching /system or /apex APKs
        const apkPaths = [];
        if (appInfo.sourceDir && appInfo.sourceDir.value) {
            apkPaths.push(String(appInfo.sourceDir.value));
        }
        try {
            const splits = appInfo.splitSourceDirs.value;
            if (splits) {
                for (let i = 0; i < splits.length; i++) {
                    if (splits[i]) apkPaths.push(String(splits[i]));
                }
            }
        } catch (_) {}

        const loadedClassNames = [];
        try {
            Java.enumerateLoadedClasses({
                onMatch(name) {
                    if (!name.startsWith('java.') && !name.startsWith('android.') && !name.startsWith('dalvik.')) {
                        loadedClassNames.push(name);
                    }
                },
                onComplete() {}
            });
        } catch (_) {}

        const ZipFile = Java.use('java.util.zip.ZipFile');
        const InputStreamReader = Java.use('java.io.InputStreamReader');
        const BufferedReader = Java.use('java.io.BufferedReader');
        const discoveredDeps = new Map(); // coord -> { ecosystem, name, version, source, exercised }

        for (let a = 0; a < apkPaths.length; a++) {
            const apk = apkPaths[a];
            let zf = null;
            try {
                zf = ZipFile.$new(apk);
                const entries = zf.entries();
                let count = 0;
                while (entries.hasMoreElements() && count < 25000) {
                    count += 1;
                    const entry = entries.nextElement();
                    const ename = String(entry.getName());
                    if (ename === 'assets/flutter_assets/NOTICES' || ename === 'assets/flutter_assets/NOTICES.Z') {
                        if (!discoveredDeps.has('flutter:flutter-engine')) {
                            discoveredDeps.set('flutter:flutter-engine', {
                                ecosystem: 'Pub',
                                name: 'flutter:flutter-engine',
                                version: null,
                                source: ename,
                                exercised: true,
                            });
                        }
                    } else if (ename.startsWith('META-INF/') && ename.endsWith('.version')) {
                        const coord = mapVersionFileToMaven(ename);
                        if (coord) {
                            const ver = readStreamFirstLine(InputStreamReader, BufferedReader, zf.getInputStream(entry));
                            if (ver && !discoveredDeps.has(coord)) {
                                const groupPrefix = coord.split(':')[0] + '.';
                                const exercised = loadedClassNames.some(c => c.startsWith(groupPrefix));
                                discoveredDeps.set(coord, { ecosystem: 'Maven', name: coord, version: ver, source: ename, exercised });
                            }
                        }
                    } else if (ename.startsWith('META-INF/maven/') && ename.endsWith('/pom.properties')) {
                        const parsed = readPomProperties(InputStreamReader, BufferedReader, zf.getInputStream(entry));
                        if (parsed) {
                            const groupPrefix = parsed.coord.split(':')[0] + '.';
                            const exercised = loadedClassNames.some(c => c.startsWith(groupPrefix));
                            discoveredDeps.set(parsed.coord, {
                                ecosystem: 'Maven',
                                name: parsed.coord,
                                version: parsed.version,
                                source: ename,
                                exercised,
                            });
                        }
                    }
                }
            } catch (_) {
            } finally {
                try { if (zf) zf.close(); } catch (_) {}
            }
        }

        // Reflection-based exact SDK version probes for popular libraries even when META-INF stripped
        const runtimeProbes = [
            ['Maven', 'com.squareup.okhttp3:okhttp', () => String(Java.use('okhttp3.OkHttp').VERSION.value)],
            ['Maven', 'com.facebook.android:facebook-android-sdk', () => String(Java.use('com.facebook.FacebookSdk').getSdkVersion())],
            ['Maven', 'io.sentry:sentry-android', () => String(Java.use('io.sentry.BuildConfig').VERSION_NAME.value)],
            ['Maven', 'org.jetbrains.kotlin:kotlin-stdlib', () => String(Java.use('kotlin.KotlinVersion').CURRENT.value.toString())],
            ['Maven', 'org.bouncycastle:bcprov-jdk15on', () => String(Java.use('org.bouncycastle.jce.provider.BouncyCastleProvider').getVersion())],
            ['Maven', 'com.google.android.gms:play-services-base', () => String(Java.use('com.google.android.gms.common.GoogleApiAvailability').GOOGLE_PLAY_SERVICES_VERSION_CODE.value)],
        ];
        for (let r = 0; r < runtimeProbes.length; r++) {
            const [eco, coord, getter] = runtimeProbes[r];
            if (!discoveredDeps.has(coord)) {
                try {
                    const ver = getter();
                    if (ver && ver !== 'null' && ver !== 'undefined') {
                        discoveredDeps.set(coord, {
                            ecosystem: eco,
                            name: coord,
                            version: ver,
                            source: 'runtime-reflection',
                            exercised: true,
                        });
                    }
                } catch (_) {}
            }
        }

        discoveredDeps.forEach((d) => {
            emitRaw('DISCOVERY', 'DEPENDENCY', d, null);
        });

        // Native libraries bundled strictly inside the app sandbox (/data/app, /data/data, /data/user, or APK splits)
        const knownNativeLibs = [
            ['libflutter.so', 'Pub', 'flutter:flutter-engine'],
            ['libsentry.so', 'Maven', 'io.sentry:sentry-native'],
            ['libsqlcipher.so', 'OSS-Fuzz', 'sqlcipher'],
            ['libmmkv.so', 'Maven', 'com.tencent:mmkv'],
            ['libcronet', 'Maven', 'org.chromium.net:cronet'],
            ['librealm-jni.so', 'Maven', 'io.realm:realm-android-library'],
            ['libconscrypt_jni.so', 'Maven', 'org.conscrypt:conscrypt-android'],
        ];
        try {
            const mods = Process.enumerateModules();
            for (let i = 0; i < mods.length; i++) {
                const m = mods[i];
                const mp = m.path || '';
                if (!mp || (!mp.startsWith('/data/app/') && !mp.startsWith('/data/data/') && !mp.startsWith('/data/user/') && !mp.includes('base.apk!') && !mp.includes('split_config.'))) continue;
                if (m.name.includes('frida') || m.name.includes('ada-inject')) continue;
                for (let kl = 0; kl < knownNativeLibs.length; kl++) {
                    const [pat, eco, pkgName] = knownNativeLibs[kl];
                    if (m.name.toLowerCase().includes(pat) && !discoveredDeps.has(pkgName)) {
                        emitRaw('DISCOVERY', 'DEPENDENCY', {
                            ecosystem: eco,
                            name: pkgName,
                            version: null,
                            source: m.name,
                            exercised: true,
                        }, null);
                    }
                }
                let nativeVer = null;
                try {
                    const sqliteSym = m.findExportByName('sqlite3_libversion');
                    if (sqliteSym) {
                        const fn = new NativeFunction(sqliteSym, 'pointer', []);
                        nativeVer = fn().readUtf8String();
                        emitRaw('DISCOVERY', 'DEPENDENCY', {
                            ecosystem: 'OSS-Fuzz',
                            name: 'sqlite3',
                            version: nativeVer,
                            source: m.name,
                            exercised: true,
                        }, null);
                    }
                    const zlibSym = m.findExportByName('zlibVersion');
                    if (zlibSym) {
                        const fn = new NativeFunction(zlibSym, 'pointer', []);
                        const zv = fn().readUtf8String();
                        emitRaw('DISCOVERY', 'DEPENDENCY', {
                            ecosystem: 'OSS-Fuzz',
                            name: 'zlib',
                            version: zv,
                            source: m.name,
                            exercised: true,
                        }, null);
                    }
                } catch (_) {}
            }
        } catch (_) {}
    });
}

function buildProbeCert() {
    const Base64 = Java.use('android.util.Base64');
    const CertificateFactory = Java.use('java.security.cert.CertificateFactory');
    const ByteArrayInputStream = Java.use('java.io.ByteArrayInputStream');
    const X509Certificate = Java.use('java.security.cert.X509Certificate');
    const derBytes = Base64.decode(PROBE_CERT_B64, 0);
    const cf = CertificateFactory.getInstance('X.509');
    const certObj = cf.generateCertificate(ByteArrayInputStream.$new(derBytes));
    const certTyped = Java.cast(certObj, X509Certificate);
    return Java.array('java.security.cert.X509Certificate', [certTyped]);
}

function isPlatformTlsClass(clsName) {
    if (!clsName) return false;
    return clsName.startsWith('com.android.org.conscrypt.')
        || clsName.startsWith('android.security.net.config.')
        || clsName.startsWith('sun.security.')
        || clsName.startsWith('javax.net.ssl.')
        || clsName.startsWith('okhttp3.internal.tls.');
}

function installTlsHooks() {
    safeInstall('SSLContext.init (Active TrustManager Proof)', 'tls', () => {
        const SSLContext = Java.use('javax.net.ssl.SSLContext');
        const X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom')
            .implementation = function (km, tms, sr) {
                markHookExecuted('SSLContext.init (Active TrustManager Proof)', 'tls');
                emit('TLS', 'SSL_CONTEXT_INIT', {
                    protocol: String(this.getProtocol ? this.getProtocol() : 'TLS'),
                    customTrustManagerCount: tms ? tms.length : 0,
                }, {
                    hookName: 'SSLContext.init (Active TrustManager Proof)',
                    subsystem: 'tls',
                    dedupeKey: 'sslcontext',
                    captureStack: true,
                });
                if (tms && !CONFIG.labUnpin) {
                    const stackInfo = getStackInfo();
                    for (let i = 0; i < tms.length; i++) {
                        const tm = tms[i];
                        if (!tm) continue;
                        const clsName = String(tm.$className || tm.getClass().getName());
                        if (isPlatformTlsClass(clsName)) continue;
                        try {
                            const xtm = Java.cast(tm, X509TrustManager);
                            const chain = buildProbeCert();
                            let acceptedUntrusted = false;
                            try {
                                xtm.checkServerTrusted(chain, 'RSA');
                                acceptedUntrusted = true;
                            } catch (_) {
                                acceptedUntrusted = false;
                            }
                            if (acceptedUntrusted) {
                                emit('TLS', 'TRUSTMANAGER_BYPASS_PROVEN', {
                                    className: clsName,
                                    proof: 'checkServerTrusted() returned without exception on untrusted self-signed X.509 certificate.',
                                }, {
                                    hookName: 'SSLContext.init (Active TrustManager Proof)',
                                    subsystem: 'tls',
                                    dedupeKey: clsName,
                                    stackInfo,
                                });
                            }
                        } catch (_) {}
                    }
                }
                return this.init(km, tms, sr);
            };
    });

    safeInstall('HostnameVerifier (Active Verification Proof)', 'tls', () => {
        const HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
        const Proxy = Java.use('java.lang.reflect.Proxy');
        const SSLSession = Java.use('javax.net.ssl.SSLSession');
        const InvocationHandler = Java.use('java.lang.reflect.InvocationHandler');

        const DummyHandler = Java.registerClass({
            name: `com.ada.probe.SslSessionHandler_${Math.floor(Math.random() * 1e6)}`,
            implements: [InvocationHandler],
            methods: {
                invoke(proxy, method, args) {
                    const m = String(method.getName());
                    if (m === 'getPeerHost') return 'ada-untrusted-probe.invalid';
                    if (m === 'getPeerCertificates') return Java.array('java.security.cert.Certificate', []);
                    if (m === 'isValid') return Java.use('java.lang.Boolean').valueOf(true);
                    if (m === 'getProtocol') return 'TLSv1.3';
                    return null;
                }
            }
        });

        function testVerifier(verifier, apiName) {
            if (!verifier || CONFIG.labUnpin) return;
            const clsName = String(verifier.$className || verifier.getClass().getName());
            emit('TLS', 'HOSTNAME_VERIFIER_REGISTERED', {
                className: clsName,
                api: apiName,
            }, {
                hookName: 'HostnameVerifier (Active Verification Proof)',
                subsystem: 'tls',
                dedupeKey: `${apiName}:${clsName}`,
                captureStack: true,
            });
            if (isPlatformTlsClass(clsName)) return;
            try {
                const ifaces = Java.array('java.lang.Class', [SSLSession.class]);
                const sessionProxy = Proxy.newProxyInstance(
                    SSLSession.class.getClassLoader(),
                    ifaces,
                    DummyHandler.$new()
                );
                const sess = Java.cast(sessionProxy, SSLSession);
                const accepted = Boolean(verifier.verify('ada-untrusted-probe.invalid', sess));
                if (accepted) {
                    emit('TLS', 'HOSTNAME_VERIFIER_BYPASS_PROVEN', {
                        className: clsName,
                        api: apiName,
                        proof: 'verify("ada-untrusted-probe.invalid", emptySession) returned true.',
                    }, {
                        hookName: 'HostnameVerifier (Active Verification Proof)',
                        subsystem: 'tls',
                        dedupeKey: clsName,
                        captureStack: true,
                    });
                }
            } catch (_) {}
        }

        HttpsURLConnection.setDefaultHostnameVerifier.implementation = function (v) {
            markHookExecuted('HostnameVerifier (Active Verification Proof)', 'tls');
            testVerifier(v, 'HttpsURLConnection.setDefaultHostnameVerifier');
            return this.setDefaultHostnameVerifier(v);
        };
        HttpsURLConnection.setHostnameVerifier.implementation = function (v) {
            markHookExecuted('HostnameVerifier (Active Verification Proof)', 'tls');
            testVerifier(v, 'HttpsURLConnection.setHostnameVerifier');
            return this.setHostnameVerifier(v);
        };
        try {
            const Builder = Java.use('okhttp3.OkHttpClient$Builder');
            Builder.hostnameVerifier.implementation = function (v) {
                markHookExecuted('HostnameVerifier (Active Verification Proof)', 'tls');
                testVerifier(v, 'OkHttpClient.Builder.hostnameVerifier');
                return this.hostnameVerifier(v);
            };
        } catch (_) {}
    });

    safeInstall('OkHttp CertificatePinner (Positive Control)', 'tls', () => {
        const Builder = Java.use('okhttp3.CertificatePinner$Builder');
        Builder.add.overload('java.lang.String', '[Ljava.lang.String;').implementation = function (pattern, pins) {
            emit('TLS', 'CERTIFICATE_PINNING_CONFIGURED', {
                pattern: String(pattern),
                pinCount: pins ? pins.length : 0,
            }, {
                hookName: 'OkHttp CertificatePinner (Positive Control)',
                subsystem: 'tls',
                dedupeKey: String(pattern),
            });
            return this.add(pattern, pins);
        };
    });
}

function isLocalLoopbackUrl(url) {
    return /^http:\/\/(localhost|127\.0\.0\.1|10\.0\.2\.2|\[::1\])([:/]|$)/i.test(url);
}

function installNetworkHooks() {
    safeInstall('java.net.URL / HttpURLConnection', 'network', () => {
        const URL = Java.use('java.net.URL');
        const HttpURLConnection = Java.use('java.net.HttpURLConnection');

        URL.openConnection.overload().implementation = function () {
            const url = String(this.toString());
            if (!url.startsWith('jar:') && !url.startsWith('file:///system/') && !url.startsWith('file:///apex/')) {
                markHookExecuted('java.net.URL / HttpURLConnection', 'network');
                if (url.startsWith('http://') && !isLocalLoopbackUrl(url)) {
                    emit('NETWORK', 'CLEARTEXT_HTTP_PROVEN', { url }, {
                        hookName: 'java.net.URL / HttpURLConnection',
                        subsystem: 'network',
                        dedupeKey: url.split('?')[0],
                        captureStack: true,
                    });
                } else if (url.startsWith('https://')) {
                    emit('NETWORK', 'TLS_ENDPOINT', { url: url.split('?')[0] }, {
                        hookName: 'java.net.URL / HttpURLConnection',
                        subsystem: 'network',
                        dedupeKey: url.split('/')[2] || url,
                        captureStack: true,
                    });
                } else {
                    emit('NETWORK', 'URL_CONNECTION', { url: url.split('?')[0] }, {
                        hookName: 'java.net.URL / HttpURLConnection',
                        subsystem: 'network',
                        dedupeKey: url.split(':')[0] || url,
                    });
                }
            }
            return this.openConnection();
        };

        HttpURLConnection.setRequestProperty.implementation = function (k, v) {
            const key = String(k || '');
            const url = String(this.getURL().toString());
            if (url.startsWith('http://') && !isLocalLoopbackUrl(url)
                && /^(authorization|cookie|x-api-key|proxy-authorization)$/i.test(key)) {
                emit('NETWORK', 'CLEARTEXT_CREDENTIAL_HEADER_PROVEN', {
                    url: url.split('?')[0],
                    header: key,
                    valuePreview: maskSecret(v),
                }, {
                    hookName: 'java.net.URL / HttpURLConnection',
                    subsystem: 'network',
                    dedupeKey: `${url.split('?')[0]}:${key}`,
                    captureStack: true,
                });
            }
            return this.setRequestProperty(k, v);
        };
    });

    safeInstall('okhttp3.RealCall', 'network', () => {
        const RealCall = Java.use('okhttp3.internal.connection.RealCall');
        function inspectRequest(call) {
            try {
                const req = call.request();
                const url = String(req.url().toString());
                if (url.startsWith('http://') && !isLocalLoopbackUrl(url)) {
                    const headers = req.headers();
                    let sensitiveHeader = null;
                    for (let i = 0; i < headers.size(); i++) {
                        const hn = String(headers.name(i));
                        if (/^(authorization|cookie|x-api-key)$/i.test(hn)) {
                            sensitiveHeader = hn;
                            break;
                        }
                    }
                    emit('NETWORK', sensitiveHeader ? 'CLEARTEXT_CREDENTIAL_HEADER_PROVEN' : 'CLEARTEXT_HTTP_PROVEN', {
                        url: url.split('?')[0],
                        header: sensitiveHeader,
                    }, {
                        hookName: 'okhttp3.RealCall',
                        subsystem: 'network',
                        dedupeKey: url.split('?')[0],
                        captureStack: true,
                    });
                } else if (url.startsWith('https://')) {
                    emit('NETWORK', 'TLS_ENDPOINT', { url: url.split('?')[0] }, {
                        hookName: 'okhttp3.RealCall',
                        subsystem: 'network',
                        dedupeKey: url.split('/')[2] || url,
                    });
                }
            } catch (_) {}
        }

        RealCall.execute.implementation = function () {
            inspectRequest(this);
            return this.execute();
        };
        RealCall.enqueue.implementation = function (cb) {
            inspectRequest(this);
            return this.enqueue(cb);
        };
    });
}

function installCryptoHooks() {
    safeInstall('javax.crypto.Cipher (ENCRYPT_MODE Proof)', 'crypto', () => {
        const Cipher = Java.use('javax.crypto.Cipher');
        const System = Java.use('java.lang.System');
        const IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
        const GCMParameterSpec = Java.use('javax.crypto.spec.GCMParameterSpec');
        const cipherTransforms = new Map();

        Cipher.getInstance.overload('java.lang.String').implementation = function (t) {
            const c = this.getInstance(t);
            cipherTransforms.set(System.identityHashCode(c), String(t));
            markHookExecuted('javax.crypto.Cipher (ENCRYPT_MODE Proof)', 'crypto');
            return c;
        };

        function handleInit(cipher, opmode, key, spec) {
            markHookExecuted('javax.crypto.Cipher (ENCRYPT_MODE Proof)', 'crypto');
            const id = System.identityHashCode(cipher);
            const transform = cipherTransforms.get(id) || String(cipher.getAlgorithm());
            const modeNum = Number(opmode);
            emit('CRYPTO', 'CIPHER_OPERATION', {
                transformation: transform,
                opmode: modeNum,
            }, {
                hookName: 'javax.crypto.Cipher (ENCRYPT_MODE Proof)',
                subsystem: 'crypto',
                dedupeKey: `${transform}:${modeNum}`,
                captureStack: true,
            });
            if (modeNum !== 1) return; // Active weak/IV proofs inspect ENCRYPT_MODE = 1
            const stackInfo = getStackInfo();

            let keyFp = 'nokey';
            try {
                if (key) {
                    const enc = key.getEncoded();
                    if (enc) keyFp = bytesToHexAndStats(enc).hex;
                }
            } catch (_) {}

            if (/^(AES|DES|DESede|Blowfish|RC2)(\/ECB\/|$)/i.test(transform) || /^(DES|DESede|RC4|ARCFOUR|Blowfish|RC2)\b/i.test(transform)) {
                emit('CRYPTO', 'WEAK_CIPHER_ENCRYPT_PROVEN', {
                    transformation: transform,
                    opmode: 1,
                }, {
                    hookName: 'javax.crypto.Cipher (ENCRYPT_MODE Proof)',
                    subsystem: 'crypto',
                    dedupeKey: transform,
                    stackInfo,
                });
            }

            if (spec) {
                let ivStats = null;
                try {
                    const ivSpec = Java.cast(spec, IvParameterSpec);
                    ivStats = bytesToHexAndStats(ivSpec.getIV());
                } catch (_) {
                    try {
                        const gcmSpec = Java.cast(spec, GCMParameterSpec);
                        ivStats = bytesToHexAndStats(gcmSpec.getIV());
                    } catch (_) {}
                }
                if (ivStats && ivStats.len >= 8) {
                    emit('CRYPTO', 'CIPHER_ENCRYPT_IV', {
                        transformation: transform,
                        keyFingerprint: keyFp,
                        ivFingerprint: ivStats.hex,
                        ivAllZero: ivStats.allZero,
                        ivLen: ivStats.len,
                    }, {
                        hookName: 'javax.crypto.Cipher (ENCRYPT_MODE Proof)',
                        subsystem: 'crypto',
                        stackInfo,
                    });
                }
            }
        }

        Cipher.init.overload('int', 'java.security.Key').implementation = function (m, k) {
            handleInit(this, m, k, null);
            return this.init(m, k);
        };
        Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec')
            .implementation = function (m, k, s) {
                handleInit(this, m, k, s);
                return this.init(m, k, s);
            };
        Cipher.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec', 'java.security.SecureRandom')
            .implementation = function (m, k, s, sr) {
                handleInit(this, m, k, s);
                return this.init(m, k, s, sr);
            };
    });

    safeInstall('javax.crypto.spec.SecretKeySpec', 'crypto', () => {
        const SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
        SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function (keyBytes, algo) {
            markHookExecuted('javax.crypto.spec.SecretKeySpec', 'crypto');
            const stats = bytesToHexAndStats(keyBytes);
            emit('CRYPTO', 'SECRET_KEY_SPEC', {
                algorithm: String(algo),
                keyLen: stats.len,
            }, {
                hookName: 'javax.crypto.spec.SecretKeySpec',
                subsystem: 'crypto',
                dedupeKey: `${algo}:${stats.len}`,
                captureStack: true,
            });
            if ((stats.allSameByte && stats.len >= 8) || (stats.allPrintableAscii && stats.len >= 16)) {
                const stackInfo = getStackInfo();
                emit('CRYPTO', 'HARDCODED_KEY_PROVEN', {
                    algorithm: String(algo),
                    keyLen: stats.len,
                    allSameByte: stats.allSameByte,
                    allPrintableAscii: stats.allPrintableAscii,
                    keyFingerprint: stats.hex,
                }, {
                    hookName: 'javax.crypto.spec.SecretKeySpec',
                    subsystem: 'crypto',
                    dedupeKey: `${algo}:${stats.hex}`,
                    stackInfo,
                });
            }
            return this.$init(keyBytes, algo);
        };
    });

    safeInstall('AndroidKeyStore / Hardware Backing', 'crypto', () => {
        const KeyStore = Java.use('java.security.KeyStore');
        KeyStore.getInstance.overload('java.lang.String').implementation = function (t) {
            const ksType = String(t);
            emit('CRYPTO', ksType === 'AndroidKeyStore' ? 'KEYSTORE_HARDWARE_USAGE' : 'KEYSTORE_USAGE', { type: ksType }, {
                hookName: 'AndroidKeyStore / Hardware Backing',
                subsystem: 'crypto',
                dedupeKey: ksType,
                captureStack: true,
            });
            return this.getInstance(t);
        };
        try {
            const KeyInfo = Java.use('android.security.keystore.KeyInfo');
            KeyInfo.isInsideSecureHardware.implementation = function () {
                const hw = Boolean(this.isInsideSecureHardware());
                if (hw) {
                    emit('CRYPTO', 'KEYSTORE_HARDWARE_BACKED', { hardwareBacked: true }, {
                        hookName: 'AndroidKeyStore / Hardware Backing',
                        subsystem: 'crypto',
                        dedupeKey: 'hwbacked',
                    });
                }
                return hw;
            };
        } catch (_) {}
    });

    safeInstall('MessageDigest / Mac / PBKDF2 / KeyGen / Base64', 'crypto', () => {
        const Cipher = Java.use('javax.crypto.Cipher');
        try {
            Cipher.doFinal.overload('[B').implementation = function (input) {
                const res = this.doFinal(input);
                let alg = 'unknown';
                try { alg = String(this.getAlgorithm()); } catch (_) {}
                emit('CRYPTO', 'CIPHER_DOFINAL', {
                    transformation: alg,
                    inputLen: input ? input.length : 0,
                    outputLen: res ? res.length : 0,
                }, {
                    hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                    subsystem: 'crypto',
                    dedupeKey: `dofinal:${alg}`,
                    captureStack: true,
                });
                return res;
            };
        } catch (_) {}

        const MessageDigest = Java.use('java.security.MessageDigest');
        MessageDigest.getInstance.overload('java.lang.String').implementation = function (algo) {
            const a = String(algo);
            emit('CRYPTO', 'MESSAGE_DIGEST', { algorithm: a }, {
                hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                subsystem: 'crypto',
                dedupeKey: a,
                captureStack: true,
            });
            return this.getInstance(algo);
        };
        const Mac = Java.use('javax.crypto.Mac');
        Mac.getInstance.overload('java.lang.String').implementation = function (algo) {
            const a = String(algo);
            emit('CRYPTO', 'MAC_INSTANCE', { algorithm: a }, {
                hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                subsystem: 'crypto',
                dedupeKey: a,
                captureStack: true,
            });
            return this.getInstance(algo);
        };
        try {
            const PBEKeySpec = Java.use('javax.crypto.spec.PBEKeySpec');
            PBEKeySpec.$init.overload('[C', '[B', 'int', 'int').implementation = function (pwd, salt, iter, keyLen) {
                const iterations = Number(iter);
                const saltLen = salt ? salt.length : 0;
                const kl = Number(keyLen);
                const stackInfo = getStackInfo();
                emit('CRYPTO', 'PBE_KEY_SPEC', { iterationCount: iterations, saltLen, keyLength: kl }, {
                    hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                    subsystem: 'crypto',
                    dedupeKey: `pbe:${iterations}:${saltLen}`,
                    stackInfo,
                });
                if ((iterations > 0 && iterations < 10000) || saltLen < 8) {
                    emit('CRYPTO', 'WEAK_PBKDF2_PROVEN', { iterationCount: iterations, saltLen, keyLength: kl }, {
                        hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                        subsystem: 'crypto',
                        dedupeKey: `wpbe:${iterations}:${saltLen}`,
                        stackInfo,
                    });
                }
                return this.$init(pwd, salt, iter, keyLen);
            };
        } catch (_) {}
        try {
            const KeyPairGenerator = Java.use('java.security.KeyPairGenerator');
            KeyPairGenerator.initialize.overload('int').implementation = function (keysize) {
                const alg = String(this.getAlgorithm());
                const sz = Number(keysize);
                const stackInfo = getStackInfo();
                emit('CRYPTO', 'KEY_GENERATION', { algorithm: alg, keySize: sz }, {
                    hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                    subsystem: 'crypto',
                    dedupeKey: `kpg:${alg}:${sz}`,
                    stackInfo,
                });
                if ((/^(RSA|DSA)/i.test(alg) && sz < 2048) || (/^EC/i.test(alg) && sz < 256)) {
                    emit('CRYPTO', 'WEAK_KEY_SIZE_PROVEN', { algorithm: alg, keySize: sz }, {
                        hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                        subsystem: 'crypto',
                        dedupeKey: `wk:${alg}:${sz}`,
                        stackInfo,
                    });
                }
                return this.initialize(keysize);
            };
        } catch (_) {}
        try {
            const KeyGenerator = Java.use('javax.crypto.KeyGenerator');
            KeyGenerator.init.overload('int').implementation = function (keysize) {
                const alg = String(this.getAlgorithm());
                const sz = Number(keysize);
                const stackInfo = getStackInfo();
                emit('CRYPTO', 'KEY_GENERATION', { algorithm: alg, keySize: sz }, {
                    hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                    subsystem: 'crypto',
                    dedupeKey: `kg:${alg}:${sz}`,
                    stackInfo,
                });
                if (/^(AES|DES|DESede)/i.test(alg) && sz < 128) {
                    emit('CRYPTO', 'WEAK_KEY_SIZE_PROVEN', { algorithm: alg, keySize: sz }, {
                        hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                        subsystem: 'crypto',
                        dedupeKey: `wk:${alg}:${sz}`,
                        stackInfo,
                    });
                }
                return this.init(keysize);
            };
        } catch (_) {}
        try {
            const B64 = Java.use('android.util.Base64');
            B64.decode.overload('java.lang.String', 'int').implementation = function (str, fl) {
                const res = this.decode(str, fl);
                try {
                    const s = str ? String(str) : '';
                    if (s.length >= 12) {
                        const info = summarizeOpaqueValue(s);
                        emit('CRYPTO', 'BASE64_DECODE', { inputLen: s.length, outputLen: res ? res.length : 0, preview: info.preview }, {
                            hookName: 'MessageDigest / Mac / PBKDF2 / KeyGen / Base64',
                            subsystem: 'crypto',
                            dedupeKey: `b64d:${info.preview}`,
                            captureStack: true,
                        });
                    }
                } catch (_) {}
                return res;
            };
        } catch (_) {}
    });
}

function installStorageHooks() {
    safeInstall('EncryptedSharedPreferences (Positive Control)', 'storage', () => {
        const EncPrefs = Java.use('androidx.security.crypto.EncryptedSharedPreferences');
        EncPrefs.create.overloads.forEach((ov) => {
            ov.implementation = function () {
                const fileName = arguments.length > 0 ? String(arguments[0]) : 'encrypted_prefs';
                ENCRYPTED_PREF_FILES.add(fileName);
                emit('PREFS', 'ENCRYPTED_PREFS_CREATE', { name: fileName }, {
                    hookName: 'EncryptedSharedPreferences (Positive Control)',
                    subsystem: 'storage',
                    dedupeKey: fileName,
                });
                return ov.apply(this, arguments);
            };
        });
    });

    safeInstall('SharedPreferences (Plaintext Concrete Secret Proof)', 'storage', () => {
        const ContextWrapper = Java.use('android.content.ContextWrapper');
        ContextWrapper.getSharedPreferences.overload('java.lang.String', 'int').implementation = function (name, mode) {
            markHookExecuted('SharedPreferences (Plaintext Concrete Secret Proof)', 'storage');
            emit('PREFS', 'PREFS_OPEN', { name: String(name), mode: Number(mode) }, {
                hookName: 'SharedPreferences (Plaintext Concrete Secret Proof)',
                subsystem: 'storage',
                dedupeKey: `open:${name}:${mode}`,
                captureStack: true,
            });
            if ((Number(mode) & 0x3) !== 0) {
                emit('PREFS', 'WORLD_ACCESSIBLE_PREFS_PROVEN', { name: String(name), mode: Number(mode) }, {
                    hookName: 'SharedPreferences (Plaintext Concrete Secret Proof)',
                    subsystem: 'storage',
                    dedupeKey: String(name),
                    captureStack: true,
                });
            }
            return this.getSharedPreferences(name, mode);
        };

        const EditorImpl = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
        EditorImpl.putString.implementation = function (k, v) {
            try {
                markHookExecuted('SharedPreferences (Plaintext Concrete Secret Proof)', 'storage');
                const valStr = v ? String(v) : '';
                const secretType = detectConcreteSecret(valStr);
                const valSummary = summarizeOpaqueValue(valStr);
                const stackInfo = secretType ? getStackInfo() : undefined;
                emit('PREFS', 'PREFS_WRITE', {
                    key: String(k),
                    valueType: 'String',
                    valueLen: valStr.length,
                    valuePreview: secretType ? maskSecret(v) : valSummary.preview,
                }, {
                    hookName: 'SharedPreferences (Plaintext Concrete Secret Proof)',
                    subsystem: 'storage',
                    dedupeKey: `write:${k}`,
                    stackInfo,
                    captureStack: !secretType,
                });
                if (secretType) {
                    const fromEncryptedWrapper = stackInfo && stackInfo.frames.some(
                        f => f.includes('EncryptedSharedPreferences')
                    );
                    if (!fromEncryptedWrapper) {
                        emit('PREFS', 'PLAINTEXT_SECRET_PROVEN', {
                            key: String(k),
                            secretType,
                            valuePreview: maskSecret(v),
                        }, {
                            hookName: 'SharedPreferences (Plaintext Concrete Secret Proof)',
                            subsystem: 'storage',
                            dedupeKey: `${k}:${secretType}`,
                            stackInfo,
                        });
                    }
                }
            } catch (_) {}
            return this.putString(k, v);
        };
    });

    safeInstall('SQLite & File I/O (Universal Storage Telemetry)', 'storage', () => {
        try {
            const SQLiteDatabase = Java.use('android.database.sqlite.SQLiteDatabase');
            SQLiteDatabase.openDatabase.overload('java.lang.String', 'android.database.sqlite.SQLiteDatabase$CursorFactory', 'int')
                .implementation = function (path, factory, flags) {
                    emit('STORAGE', 'SQLITE_OPEN', { path: String(path), flags: Number(flags) }, {
                        hookName: 'SQLite & File I/O (Universal Storage Telemetry)',
                        subsystem: 'storage',
                        dedupeKey: String(path),
                        captureStack: true,
                    });
                    return this.openDatabase(path, factory, flags);
                };
            SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function (sql, args) {
                try {
                    const safeSql = sanitizeSql(sql);
                    emit('STORAGE', 'SQLITE_QUERY', { sql: safeSql }, {
                        hookName: 'SQLite & File I/O (Universal Storage Telemetry)',
                        subsystem: 'storage',
                        dedupeKey: safeSql.slice(0, 64),
                        captureStack: true,
                    });
                } catch (_) {}
                return this.rawQuery(sql, args);
            };
            SQLiteDatabase.execSQL.overload('java.lang.String').implementation = function (sql) {
                try {
                    const safeSql = sanitizeSql(sql);
                    emit('STORAGE', 'SQLITE_EXEC', { sql: safeSql }, {
                        hookName: 'SQLite & File I/O (Universal Storage Telemetry)',
                        subsystem: 'storage',
                        dedupeKey: safeSql.slice(0, 64),
                        captureStack: true,
                    });
                } catch (_) {}
                return this.execSQL(sql);
            };
        } catch (_) {}
        try {
            const ContextWrapper = Java.use('android.content.ContextWrapper');
            ContextWrapper.openFileOutput.implementation = function (name, mode) {
                emit('STORAGE', 'FILE_OPEN_OUTPUT', { name: String(name), mode: Number(mode) }, {
                    hookName: 'SQLite & File I/O (Universal Storage Telemetry)',
                    subsystem: 'storage',
                    dedupeKey: String(name),
                    captureStack: true,
                });
                return this.openFileOutput(name, mode);
            };
        } catch (_) {}
        try {
            const FileOutputStream = Java.use('java.io.FileOutputStream');
            FileOutputStream.$init.overload('java.io.File', 'boolean').implementation = function (f, append) {
                const p = f ? String(f.getPath()) : '';
                if (p && !/^\/(proc|sys|system|apex|dev)\//.test(p)) {
                    emit('STORAGE', 'FILE_WRITE', { path: p, append: Boolean(append) }, {
                        hookName: 'SQLite & File I/O (Universal Storage Telemetry)',
                        subsystem: 'storage',
                        dedupeKey: `fw:${p}`,
                        captureStack: true,
                    });
                }
                return this.$init(f, append);
            };
        } catch (_) {}
    });

    safeInstall('Logcat Concrete Secret Proof', 'resilience', () => {
        const SPAM_TAGS = /^(ViewRootImpl|BLASTBufferQueue|InsetsController|Choreographer|OpenGLRenderer|ProfileInstaller|CompatibilityChangeReporter|DesktopModeFlags|HWUI|ImeTracker|BufferQueueProducer)/;
        const Log = Java.use('android.util.Log');
        ['v', 'd', 'i', 'w', 'e'].forEach((lvl) => {
            try {
                Log[lvl].overload('java.lang.String', 'java.lang.String').implementation = function (tag, msg) {
                    const tagStr = String(tag || '');
                    const msgStr = msg ? String(msg) : '';
                    const secretType = detectConcreteSecret(msgStr);
                    if (secretType) {
                        emit('RESILIENCE', 'LOG_SECRET_LEAK_PROVEN', {
                            tag: tagStr,
                            level: lvl,
                            secretType,
                            valuePreview: maskSecret(msg),
                        }, {
                            hookName: 'Logcat Concrete Secret Proof',
                            subsystem: 'resilience',
                            dedupeKey: `${tagStr}:${secretType}`,
                            captureStack: true,
                        });
                    } else if (!SPAM_TAGS.test(tagStr)) {
                        emit('RESILIENCE', 'LOG_CALL', {
                            tag: tagStr,
                            level: lvl,
                            preview: msgStr.slice(0, 100),
                        }, {
                            hookName: 'Logcat Concrete Secret Proof',
                            subsystem: 'resilience',
                            dedupeKey: `log:${tagStr}:${lvl}`,
                            captureStack: true,
                        });
                    }
                    return this[lvl](tag, msg);
                };
            } catch (_) {}
        });
    });
}

function installWebViewHooks() {
    safeInstall('android.webkit.WebView (Correlated Proofs)', 'webview', () => {
        const System = Java.use('java.lang.System');
        const WebView = Java.use('android.webkit.WebView');
        const WebSettings = Java.use('android.webkit.WebSettings');

        function wvEntry(wv) {
            const id = System.identityHashCode(wv);
            let e = WEBVIEW_STATE.get(id);
            if (!e) {
                e = { interfaces: [], untrustedUrl: null };
                WEBVIEW_STATE.set(id, e);
            }
            return { id, e };
        }

        WebView.addJavascriptInterface.implementation = function (obj, name) {
            markHookExecuted('android.webkit.WebView (Correlated Proofs)', 'webview');
            const { e } = wvEntry(this);
            const iface = String(name);
            emit('WEBVIEW', 'JS_INTERFACE_ADDED', { interfaceName: iface }, {
                hookName: 'android.webkit.WebView (Correlated Proofs)',
                subsystem: 'webview',
                dedupeKey: `iface:${iface}`,
                captureStack: true,
            });
            if (!e.interfaces.includes(iface)) e.interfaces.push(iface);
            if (e.untrustedUrl) {
                emit('WEBVIEW', 'JS_BRIDGE_UNTRUSTED_URL_PROVEN', {
                    interfaceName: iface,
                    url: e.untrustedUrl.split('?')[0],
                }, {
                    hookName: 'android.webkit.WebView (Correlated Proofs)',
                    subsystem: 'webview',
                    dedupeKey: `${iface}:${e.untrustedUrl.split('?')[0]}`,
                    captureStack: true,
                });
            }
            return this.addJavascriptInterface(obj, name);
        };

        WebView.loadUrl.overload('java.lang.String').implementation = function (url) {
            markHookExecuted('android.webkit.WebView (Correlated Proofs)', 'webview');
            const u = String(url || '');
            emit('WEBVIEW', 'LOAD_URL', { url: u.split('?')[0] }, {
                hookName: 'android.webkit.WebView (Correlated Proofs)',
                subsystem: 'webview',
                dedupeKey: u.split('?')[0],
                captureStack: true,
            });
            const isUntrusted = (u.startsWith('http://') && !isLocalLoopbackUrl(u))
                || (u.startsWith('file://') && !u.startsWith('file:///android_asset/'));
            if (isUntrusted) {
                const { e } = wvEntry(this);
                e.untrustedUrl = u;
                if (e.interfaces.length > 0) {
                    emit('WEBVIEW', 'JS_BRIDGE_UNTRUSTED_URL_PROVEN', {
                        interfaceName: e.interfaces.join(','),
                        url: u.split('?')[0],
                    }, {
                        hookName: 'android.webkit.WebView (Correlated Proofs)',
                        subsystem: 'webview',
                        dedupeKey: u.split('?')[0],
                        captureStack: true,
                    });
                }
            }
            return this.loadUrl(url);
        };

        WebSettings.setAllowUniversalAccessFromFileURLs.implementation = function (allow) {
            if (allow) {
                emit('WEBVIEW', 'UNIVERSAL_FILE_ACCESS_PROVEN', { setting: 'allowUniversalAccessFromFileURLs' }, {
                    hookName: 'android.webkit.WebView (Correlated Proofs)',
                    subsystem: 'webview',
                    dedupeKey: 'universalFile',
                    captureStack: true,
                });
            }
            return this.setAllowUniversalAccessFromFileURLs(allow);
        };

        WebSettings.setMixedContentMode.implementation = function (mode) {
            if (Number(mode) === 0) {
                emit('WEBVIEW', 'MIXED_CONTENT_PROVEN', { mode: 'MIXED_CONTENT_ALWAYS_ALLOW' }, {
                    hookName: 'android.webkit.WebView (Correlated Proofs)',
                    subsystem: 'webview',
                    dedupeKey: 'mixedContent',
                    captureStack: true,
                });
            }
            return this.setMixedContentMode(mode);
        };

        try {
            const WebViewClient = Java.use('android.webkit.WebViewClient');
            WebViewClient.onReceivedSslError.implementation = function (view, handler, error) {
                markHookExecuted('android.webkit.WebView (Correlated Proofs)', 'webview');
                try {
                    const clsName = String(this.$className || this.getClass().getName());
                    if (!clsName.startsWith('android.webkit.')) {
                        const SslErrorHandler = Java.use('android.webkit.SslErrorHandler');
                        const origProceed = SslErrorHandler.proceed;
                        SslErrorHandler.proceed.implementation = function () {
                            emit('WEBVIEW', 'SSL_ERROR_PROCEED_PROVEN', {
                                className: clsName,
                            }, {
                                hookName: 'android.webkit.WebView (Correlated Proofs)',
                                subsystem: 'webview',
                                dedupeKey: clsName,
                                captureStack: true,
                            });
                            return origProceed.apply(this, arguments);
                        };
                    }
                } catch (_) {}
                return this.onReceivedSslError(view, handler, error);
            };
        } catch (_) {}
    });
}

function installIpcAndProcessHooks() {
    safeInstall('PendingIntent (Implicit Mutable Proof)', 'ipc', () => {
        const PendingIntent = Java.use('android.app.PendingIntent');
        const FLAG_MUTABLE = 0x02000000;
        const FLAG_IMMUTABLE = 0x04000000;
        const FLAG_NO_CREATE = 0x20000000;

        function checkPi(method, intent, flags) {
            markHookExecuted('PendingIntent (Implicit Mutable Proof)', 'ipc');
            const f = Number(flags) || 0;
            const actionStr = intent && intent.getAction() ? String(intent.getAction()) : null;
            emit('IPC', 'PENDING_INTENT_CREATE', {
                method,
                flags: f,
                action: actionStr,
            }, {
                hookName: 'PendingIntent (Implicit Mutable Proof)',
                subsystem: 'ipc',
                dedupeKey: `pi:${method}:${actionStr || 'none'}:${f}`,
                captureStack: true,
            });
            const isMutable = (f & FLAG_MUTABLE) !== 0 || ((f & FLAG_IMMUTABLE) === 0 && (f & FLAG_NO_CREATE) === 0);
            if (!isMutable || (f & FLAG_NO_CREATE) !== 0 || !intent) return;
            try {
                const comp = intent.getComponent();
                const pkg = intent.getPackage();
                if (comp === null && pkg === null) {
                    const stackInfo = getStackInfo();
                    emit('IPC', 'IMPLICIT_MUTABLE_PENDING_INTENT_PROVEN', {
                        method,
                        flags: f,
                        action: actionStr,
                    }, {
                        hookName: 'PendingIntent (Implicit Mutable Proof)',
                        subsystem: 'ipc',
                        dedupeKey: `${method}:${f}`,
                        stackInfo,
                    });
                }
            } catch (_) {}
        }

        ['getActivity', 'getBroadcast', 'getService', 'getForegroundService'].forEach((m) => {
            if (!PendingIntent[m]) return;
            PendingIntent[m].overloads.forEach((ov) => {
                ov.implementation = function () {
                    const args = Array.prototype.slice.call(arguments);
                    if (args.length >= 4) checkPi(m, args[2], args[3]);
                    return ov.apply(this, arguments);
                };
            });
        });
    });

    safeInstall('Activity / Intent / Privacy / Tamper (API Monitor)', 'ipc', () => {
        try {
            const Activity = Java.use('android.app.Activity');
            Activity.onResume.implementation = function () {
                const cls = String(this.$className || this.getClass().getName());
                let intentAction = null;
                let dataUri = null;
                try {
                    const it = this.getIntent();
                    if (it) {
                        if (it.getAction()) intentAction = String(it.getAction());
                        if (it.getDataString()) dataUri = String(it.getDataString());
                    }
                } catch (_) {}
                emit('UI', 'ACTIVITY_RESUMED', { className: cls, action: intentAction, dataUri }, {
                    hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                    subsystem: 'ui',
                    dedupeKey: cls,
                });
                return this.onResume();
            };
        } catch (_) {}
        try {
            const ContextWrapper = Java.use('android.content.ContextWrapper');
            ContextWrapper.startActivity.overload('android.content.Intent').implementation = function (intent) {
                const action = intent && intent.getAction() ? String(intent.getAction()) : null;
                const comp = intent && intent.getComponent() ? String(intent.getComponent().flattenToShortString()) : null;
                const dataUri = intent && intent.getDataString() ? String(intent.getDataString()) : null;
                emit('IPC', 'START_ACTIVITY', { action, component: comp, dataUri }, {
                    hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                    subsystem: 'ipc',
                    dedupeKey: `${action || ''}:${comp || ''}`,
                    captureStack: true,
                });
                return this.startActivity(intent);
            };
            ContextWrapper.sendBroadcast.overload('android.content.Intent').implementation = function (intent) {
                const action = intent && intent.getAction() ? String(intent.getAction()) : null;
                emit('IPC', 'SEND_BROADCAST', { action }, {
                    hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                    subsystem: 'ipc',
                    dedupeKey: action || 'broadcast',
                    captureStack: true,
                });
                return this.sendBroadcast(intent);
            };
        } catch (_) {}
        try {
            const ContentResolver = Java.use('android.content.ContentResolver');
            ContentResolver.query.overload('android.net.Uri', '[Ljava.lang.String;', 'java.lang.String', '[Ljava.lang.String;', 'java.lang.String')
                .implementation = function (uri, proj, sel, selArgs, sort) {
                    const u = uri ? String(uri.toString()) : '';
                    emit('IPC', 'CONTENT_QUERY', { uri: u }, {
                        hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                        subsystem: 'ipc',
                        dedupeKey: `cq:${u.split('?')[0]}`,
                        captureStack: true,
                    });
                    return this.query(uri, proj, sel, selArgs, sort);
                };
        } catch (_) {}
        try {
            const ClipboardManager = Java.use('android.content.ClipboardManager');
            ClipboardManager.getPrimaryClip.implementation = function () {
                emit('PRIVACY', 'CLIPBOARD_READ', {}, {
                    hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                    subsystem: 'privacy',
                    dedupeKey: 'clip_read',
                    captureStack: true,
                });
                return this.getPrimaryClip();
            };
            ClipboardManager.setPrimaryClip.implementation = function (clip) {
                let text = '';
                try {
                    if (clip && clip.getItemCount() > 0) {
                        const t = clip.getItemAt(0).getText();
                        if (t) text = String(t);
                    }
                } catch (_) {}
                const st = detectConcreteSecret(text);
                emit('PRIVACY', 'CLIPBOARD_WRITE', { length: text.length, preview: st ? maskSecret(text) : text.slice(0, 48) }, {
                    hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                    subsystem: 'privacy',
                    dedupeKey: `clip_w:${text.slice(0, 16)}`,
                    captureStack: true,
                });
                if (st) {
                    emit('PRIVACY', 'CLIPBOARD_SECRET_PROVEN', { secretType: st, valuePreview: maskSecret(text) }, {
                        hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                        subsystem: 'privacy',
                        dedupeKey: st,
                        captureStack: true,
                    });
                }
                return this.setPrimaryClip(clip);
            };
        } catch (_) {}
        try {
            const Secure = Java.use('android.provider.Settings$Secure');
            Secure.getString.implementation = function (cr, name) {
                const n = String(name || '');
                if (n === 'android_id' || n === 'advertising_id') {
                    emit('PRIVACY', 'DEVICE_ID_READ', { key: n }, {
                        hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                        subsystem: 'privacy',
                        dedupeKey: n,
                        captureStack: true,
                    });
                }
                return this.getString(cr, name);
            };
        } catch (_) {}
        try {
            const FileCls = Java.use('java.io.File');
            FileCls.exists.implementation = function () {
                const p = String(this.getPath() || '');
                if (/(^|\/)(su|magisk|Superuser\.apk|busybox|frida-server)$/i.test(p)) {
                    emit('RESILIENCE', 'TAMPER_ROOT_CHECK', { path: p }, {
                        hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                        subsystem: 'resilience',
                        dedupeKey: `rootchk:${p}`,
                        captureStack: true,
                    });
                }
                return this.exists();
            };
        } catch (_) {}
        try {
            const DebugCls = Java.use('android.os.Debug');
            DebugCls.isDebuggerConnected.implementation = function () {
                emit('RESILIENCE', 'DEBUGGER_CHECK', {}, {
                    hookName: 'Activity / Intent / Privacy / Tamper (API Monitor)',
                    subsystem: 'resilience',
                    dedupeKey: 'dbg_chk',
                    captureStack: true,
                });
                return this.isDebuggerConnected();
            };
        } catch (_) {}
    });

    safeInstall('Runtime.exec / ProcessBuilder (Unsafe Execution Proof)', 'process', () => {
        function isDangerousCommand(cmd) {
            const c = String(cmd || '').trim();
            if (!c || c.includes('trigger_perfetto') || c.includes('getprop') || c === 'which su') return false;
            return /(^|\s)(\/system\/bin\/)?(sh|ash)\s+-c\b/i.test(c)
                || /^\/(data|sdcard|storage\/emulated)\//i.test(c);
        }

        const ProcessBuilder = Java.use('java.lang.ProcessBuilder');
        ProcessBuilder.start.implementation = function () {
            markHookExecuted('Runtime.exec / ProcessBuilder (Unsafe Execution Proof)', 'process');
            try {
                const cmd = String(this.command().toString());
                const stackInfo = getStackInfo();
                emit('PROCESS', 'COMMAND_EXEC', { command: cmd }, {
                    hookName: 'Runtime.exec / ProcessBuilder (Unsafe Execution Proof)',
                    subsystem: 'process',
                    dedupeKey: `exec:${cmd.slice(0, 80)}`,
                    stackInfo,
                });
                if (isDangerousCommand(cmd) && !isPureFrameworkStack(stackInfo.frames)) {
                    emit('PROCESS', 'UNSAFE_EXEC_PROVEN', { command: cmd }, {
                        hookName: 'Runtime.exec / ProcessBuilder (Unsafe Execution Proof)',
                        subsystem: 'process',
                        dedupeKey: cmd,
                        stackInfo,
                    });
                }
            } catch (_) {}
            return this.start();
        };

        function formatExecArg(first) {
            if (!first) return '';
            if (typeof first === 'string') return first;
            if (typeof first.length === 'number') {
                const parts = [];
                for (let i = 0; i < first.length && i < 16; i++) {
                    parts.push(String(first[i]));
                }
                return parts.join(' ');
            }
            return String(first);
        }

        const Runtime = Java.use('java.lang.Runtime');
        Runtime.exec.overloads.forEach((ov) => {
            ov.implementation = function () {
                markHookExecuted('Runtime.exec / ProcessBuilder (Unsafe Execution Proof)', 'process');
                try {
                    const cmd = formatExecArg(arguments[0]);
                    const stackInfo = getStackInfo();
                    emit('PROCESS', 'COMMAND_EXEC', { command: cmd }, {
                        hookName: 'Runtime.exec / ProcessBuilder (Unsafe Execution Proof)',
                        subsystem: 'process',
                        dedupeKey: `exec:${cmd.slice(0, 80)}`,
                        stackInfo,
                    });
                    if (isDangerousCommand(cmd) && !isPureFrameworkStack(stackInfo.frames)) {
                        emit('PROCESS', 'UNSAFE_EXEC_PROVEN', { command: cmd }, {
                            hookName: 'Runtime.exec / ProcessBuilder (Unsafe Execution Proof)',
                            subsystem: 'process',
                            dedupeKey: cmd,
                            stackInfo,
                        });
                    }
                } catch (_) {}
                return ov.apply(this, arguments);
            };
        });
    });

    safeInstall('Dynamic Code Loading (Writable Path Proof)', 'libload', () => {
        const WRITABLE_RE = /^(\/sdcard\/|\/storage\/emulated\/|\/data\/local\/tmp\/|\/cache\/)/;
        const BaseDexClassLoader = Java.use('dalvik.system.BaseDexClassLoader');
        BaseDexClassLoader.$init.overloads.forEach((ov) => {
            ov.implementation = function () {
                const path = arguments.length > 0 ? String(arguments[0] || '') : '';
                if (WRITABLE_RE.test(path) && !path.includes('frida') && !path.includes('ada-inject')) {
                    emit('LIBLOAD', 'WRITABLE_CODE_LOAD_PROVEN', { path }, {
                        hookName: 'Dynamic Code Loading (Writable Path Proof)',
                        subsystem: 'libload',
                        dedupeKey: path,
                        captureStack: true,
                    });
                }
                return ov.apply(this, arguments);
            };
        });
    });

    safeInstall('Window FLAG_SECURE / Biometric (Positive Controls)', 'resilience', () => {
        const Win = Java.use('android.view.Window');
        Win.setFlags.implementation = function (flags, mask) {
            if ((Number(flags) & 0x2000) !== 0 && (Number(mask) & 0x2000) !== 0) {
                emit('RESILIENCE', 'FLAG_SECURE_SET', { flags: Number(flags) }, {
                    hookName: 'Window FLAG_SECURE / Biometric (Positive Controls)',
                    subsystem: 'resilience',
                    dedupeKey: 'flagSecure',
                });
            }
            return this.setFlags(flags, mask);
        };
        try {
            const Bp = Java.use('androidx.biometric.BiometricPrompt');
            Bp.authenticate.overload('androidx.biometric.BiometricPrompt$PromptInfo', 'androidx.biometric.BiometricPrompt$CryptoObject')
                .implementation = function (info, cryptoObj) {
                    if (cryptoObj !== null) {
                        emit('AUTH', 'BIOMETRIC_CRYPTO_BOUND', { cryptoBound: true }, {
                            hookName: 'Window FLAG_SECURE / Biometric (Positive Controls)',
                            subsystem: 'resilience',
                            dedupeKey: 'biometricCrypto',
                        });
                    }
                    return this.authenticate(info, cryptoObj);
                };
        } catch (_) {}
    });
}

function flushSummary() {
    const throttled = {};
    SUPPRESSED_THROTTLE_COUNTS.forEach((v, k) => { throttled[k] = v; });
    const hooks = [];
    HOOK_STATUS.forEach((v) => hooks.push(v));
    emitRaw('SESSION', 'FLUSH_SUMMARY', {
        hooks,
        throttled_counts: throttled,
    }, null);
}

if (typeof rpc !== 'undefined') {
    rpc.exports = {
        ping() { return { ok: true, sessionId: SESSION_ID, pid: Process.id }; },
        flush() { flushSummary(); return true; },
        getCoverage() { return Array.from(HOOK_STATUS.values()); },
    };
}

Java.perform(() => {
    discoverRuntimeEnvironmentAndDeps();
    installTlsHooks();
    installNetworkHooks();
    installCryptoHooks();
    installStorageHooks();
    installWebViewHooks();
    installIpcAndProcessHooks();
    installNativeHooks();
    emitRaw('SESSION', 'AGENT_READY', {
        sessionId: SESSION_ID,
        package: TARGET_PACKAGE,
        hookCount: HOOK_STATUS.size,
    }, null);
});

function installNativeHooks() {
    safeInstall('Native libc DNS & Socket (Flutter/NDK Network)', 'native_network', () => {
        const libc = Process.findModuleByName('libc.so');
        if (!libc) throw new Error('libc.so not loaded');

        const getaddrinfoPtr = libc.findExportByName('getaddrinfo');
        if (getaddrinfoPtr) {
            Interceptor.attach(getaddrinfoPtr, {
                onEnter(args) {
                    try {
                        if (args[0].isNull()) return;
                        const host = args[0].readCString();
                        if (host && host.length > 0 && !/^(localhost|127\.|::1)/.test(host)) {
                            emit('NETWORK', 'DNS_LOOKUP', { host }, {
                                hookName: 'Native libc DNS & Socket (Flutter/NDK Network)',
                                subsystem: 'native_network',
                                dedupeKey: `dns:${host}`,
                            });
                        }
                    } catch (_) {}
                }
            });
        }

        const connectPtr = libc.findExportByName('connect');
        if (connectPtr) {
            Interceptor.attach(connectPtr, {
                onEnter(args) {
                    try {
                        const addr = args[1];
                        if (addr.isNull()) return;
                        const family = addr.readU16();
                        if (family === 2) {
                            const portHi = addr.add(2).readU8();
                            const portLo = addr.add(3).readU8();
                            const port = (portHi << 8) | portLo;
                            const ip = [
                                addr.add(4).readU8(),
                                addr.add(5).readU8(),
                                addr.add(6).readU8(),
                                addr.add(7).readU8(),
                            ].join('.');
                            if (!ip.startsWith('127.') && ip !== '0.0.0.0') {
                                emit('NETWORK', 'NATIVE_CONNECT', { ip, port, family: 'IPv4' }, {
                                    hookName: 'Native libc DNS & Socket (Flutter/NDK Network)',
                                    subsystem: 'native_network',
                                    dedupeKey: `v4:${ip}:${port}`,
                                });
                            }
                        } else if (family === 10) {
                            const portHi = addr.add(2).readU8();
                            const portLo = addr.add(3).readU8();
                            const port = (portHi << 8) | portLo;
                            const b = [];
                            for (let k = 0; k < 16; k++) b.push(addr.add(8 + k).readU8());
                            const isV4Mapped = b[0] === 0 && b[1] === 0 && b[2] === 0 && b[3] === 0
                                && b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0
                                && b[8] === 0 && b[9] === 0 && b[10] === 0xff && b[11] === 0xff;
                            const isLoopback = b.slice(0, 15).every(x => x === 0) && (b[15] === 0 || b[15] === 1);
                            if (isV4Mapped) {
                                const ip = `${b[12]}.${b[13]}.${b[14]}.${b[15]}`;
                                if (!ip.startsWith('127.') && ip !== '0.0.0.0') {
                                    emit('NETWORK', 'NATIVE_CONNECT', { ip, port, family: 'IPv4-mapped' }, {
                                        hookName: 'Native libc DNS & Socket (Flutter/NDK Network)',
                                        subsystem: 'native_network',
                                        dedupeKey: `v4:${ip}:${port}`,
                                    });
                                }
                            } else if (!isLoopback) {
                                const parts = [];
                                for (let k = 0; k < 16; k += 2) {
                                    parts.push(((b[k] << 8) | b[k + 1]).toString(16));
                                }
                                const ip6 = parts.join(':');
                                emit('NETWORK', 'NATIVE_CONNECT', { ip: ip6, port, family: 'IPv6' }, {
                                    hookName: 'Native libc DNS & Socket (Flutter/NDK Network)',
                                    subsystem: 'native_network',
                                    dedupeKey: `v6:${ip6}:${port}`,
                                });
                            }
                        }
                    } catch (_) {}
                }
            });
        }
    });

    safeInstall('Native BoringSSL / OpenSSL (Flutter/NDK TLS)', 'native_tls', () => {
        let hooked = false;
        const mods = Process.enumerateModules();
        for (let i = 0; i < mods.length; i++) {
            const m = mods[i];
            if (!/(flutter|ssl|boringssl|cronet)/i.test(m.name)) continue;
            const verifyPtr = m.findExportByName('SSL_CTX_set_custom_verify') || m.findExportByName('SSL_set_custom_verify');
            if (verifyPtr) {
                hooked = true;
                Interceptor.attach(verifyPtr, {
                    onEnter() {
                        emit('TLS', 'NATIVE_CUSTOM_VERIFY', { module: m.name }, {
                            hookName: 'Native BoringSSL / OpenSSL (Flutter/NDK TLS)',
                            subsystem: 'native_tls',
                            dedupeKey: `verify:${m.name}`,
                        });
                    }
                });
            }
            const handshakePtr = m.findExportByName('SSL_do_handshake') || m.findExportByName('SSL_connect');
            if (handshakePtr) {
                hooked = true;
                Interceptor.attach(handshakePtr, {
                    onEnter() {
                        emit('TLS', 'NATIVE_TLS_HANDSHAKE', { module: m.name }, {
                            hookName: 'Native BoringSSL / OpenSSL (Flutter/NDK TLS)',
                            subsystem: 'native_tls',
                            dedupeKey: `hs:${m.name}`,
                        });
                    }
                });
            }
            const writePtr = m.findExportByName('SSL_write');
            if (writePtr) {
                hooked = true;
                Interceptor.attach(writePtr, {
                    onEnter(args) {
                        try {
                            const len = args[2].toInt32();
                            if (len <= 12 || len > 16384) return;
                            const head = args[1].readUtf8String(Math.min(len, 640));
                            if (!head) return;
                            const reqMatch = /^(GET|POST|PUT|DELETE|PATCH|HEAD)\s+(\S+)\s+HTTP\//i.exec(head);
                            if (reqMatch) {
                                const hostMatch = /\r\nHost:\s*([^\r\n]+)/i.exec(head);
                                const host = hostMatch ? hostMatch[1].trim() : null;
                                const method = reqMatch[1].toUpperCase();
                                const reqPath = reqMatch[2];
                                if (host) {
                                    emit('NETWORK', 'TLS_ENDPOINT', {
                                        method,
                                        host,
                                        path: reqPath.split('?')[0],
                                        url: `https://${host}${reqPath.split('?')[0]}`,
                                    }, {
                                        hookName: 'Native BoringSSL / OpenSSL (Flutter/NDK TLS)',
                                        subsystem: 'native_tls',
                                        dedupeKey: `sslw:${host}:${reqPath.split('?')[0]}`,
                                    });
                                }
                            }
                        } catch (_) {}
                    }
                });
            }
        }
        if (!hooked) {
            throw new Error('No native BoringSSL/OpenSSL symbols exported in loaded modules');
        }
    });
}

if (typeof setInterval === 'function') {
    setInterval(() => {
        try { flushSummary(); } catch (_) {}
    }, 5000);
}
