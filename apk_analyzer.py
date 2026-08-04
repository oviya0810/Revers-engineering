"""
apk_analyzer.py
Core APK analysis module using androguard.
Performs static analysis: permission analysis, API call detection,
URL/IP extraction, and risk scoring.
"""

import re
import hashlib
import zipfile
import os
from typing import Dict, List, Tuple, Any

# ── Dangerous permissions catalogue ────────────────────────────────────────────
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS":              ("HIGH",   "Can read private SMS messages"),
    "android.permission.SEND_SMS":              ("HIGH",   "Can send SMS (potential toll fraud)"),
    "android.permission.RECEIVE_SMS":           ("HIGH",   "Can intercept incoming SMS / OTPs"),
    "android.permission.READ_CALL_LOG":         ("HIGH",   "Can read call history"),
    "android.permission.PROCESS_OUTGOING_CALLS":("HIGH",   "Can intercept / redirect calls"),
    "android.permission.RECORD_AUDIO":          ("HIGH",   "Can record microphone audio"),
    "android.permission.CAMERA":                ("MEDIUM", "Can access device camera"),
    "android.permission.ACCESS_FINE_LOCATION":  ("HIGH",   "Precise GPS location access"),
    "android.permission.ACCESS_COARSE_LOCATION":("MEDIUM", "Approximate location access"),
    "android.permission.READ_CONTACTS":         ("MEDIUM", "Can read contact list"),
    "android.permission.WRITE_CONTACTS":        ("MEDIUM", "Can modify contacts"),
    "android.permission.GET_ACCOUNTS":          ("MEDIUM", "Can access device accounts"),
    "android.permission.USE_CREDENTIALS":       ("HIGH",   "Can use stored account credentials"),
    "android.permission.MANAGE_ACCOUNTS":       ("HIGH",   "Can manage device accounts"),
    "android.permission.READ_EXTERNAL_STORAGE": ("LOW",    "Can read files on SD card"),
    "android.permission.WRITE_EXTERNAL_STORAGE":("MEDIUM", "Can write files to SD card"),
    "android.permission.INTERNET":              ("LOW",    "Network access (required by most apps)"),
    "android.permission.RECEIVE_BOOT_COMPLETED":("MEDIUM", "Starts automatically on device boot"),
    "android.permission.WAKE_LOCK":             ("LOW",    "Can prevent CPU/screen from sleeping"),
    "android.permission.VIBRATE":               ("LOW",    "Can control device vibration"),
    "android.permission.CHANGE_WIFI_STATE":     ("MEDIUM", "Can change Wi-Fi connection"),
    "android.permission.ACCESS_WIFI_STATE":     ("LOW",    "Can read Wi-Fi state"),
    "android.permission.BLUETOOTH":             ("LOW",    "Can use Bluetooth"),
    "android.permission.BLUETOOTH_ADMIN":       ("MEDIUM", "Can administer Bluetooth"),
    "android.permission.NFC":                   ("MEDIUM", "Can use NFC hardware"),
    "android.permission.READ_PHONE_STATE":      ("HIGH",   "Can read IMEI, phone number, call state"),
    "android.permission.CALL_PHONE":            ("HIGH",   "Can make phone calls without user"),
    "android.permission.ADD_VOICEMAIL":         ("MEDIUM", "Can add voicemail"),
    "android.permission.USE_SIP":               ("MEDIUM", "Can use SIP/VoIP"),
    "android.permission.REQUEST_INSTALL_PACKAGES":("HIGH", "Can silently install other APKs"),
    "android.permission.DELETE_PACKAGES":       ("HIGH",   "Can uninstall applications"),
    "android.permission.INSTALL_PACKAGES":      ("HIGH",   "Can install packages — high risk"),
    "android.permission.BIND_DEVICE_ADMIN":     ("HIGH",   "Can act as device administrator"),
    "android.permission.CHANGE_COMPONENT_ENABLED_STATE":("HIGH","Can enable/disable components"),
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS":("HIGH","Can mount file systems"),
    "android.permission.MASTER_CLEAR":          ("CRITICAL","Can factory-reset the device"),
    "android.permission.FACTORY_RESET":         ("CRITICAL","Can factory-reset the device"),
    "android.permission.REBOOT":                ("HIGH",   "Can reboot the device"),
    "android.permission.SET_WALLPAPER":         ("LOW",    "Can change wallpaper"),
    "android.permission.WRITE_SETTINGS":        ("MEDIUM", "Can modify system settings"),
    "android.permission.WRITE_SECURE_SETTINGS": ("HIGH",   "Can modify secure system settings"),
    "android.permission.DUMP":                  ("HIGH",   "Can dump system state (data leak)"),
    "android.permission.READ_LOGS":             ("HIGH",   "Can read system logs"),
    "android.permission.SYSTEM_ALERT_WINDOW":   ("MEDIUM", "Can draw overlays over other apps"),
    "android.permission.DISABLE_KEYGUARD":      ("HIGH",   "Can disable lock screen"),
    "android.permission.STATUS_BAR":            ("MEDIUM", "Can expand/collapse status bar"),
    "android.permission.KILL_BACKGROUND_PROCESSES":("LOW","Can terminate background processes"),
    "android.permission.FOREGROUND_SERVICE":    ("LOW",    "Can run persistent foreground services"),
    "android.permission.REQUEST_DELETE_PACKAGES":("MEDIUM","Can request app uninstall"),
    "android.permission.HIDE_OVERLAY_WINDOWS":  ("MEDIUM", "Can hide overlay windows"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE":("HIGH","Full UI access — spyware risk"),
    "android.permission.BIND_INPUT_METHOD":     ("HIGH",   "Can intercept all keystrokes"),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE":("HIGH","Can read all notifications"),
}

# ── Suspicious API patterns ─────────────────────────────────────────────────────
SUSPICIOUS_API_PATTERNS = [
    # Reflection / dynamic code loading
    (r"dalvik/system/DexClassLoader",       "HIGH",   "Dynamic DEX loading — may load hidden code"),
    (r"dalvik/system/PathClassLoader",      "MEDIUM", "Custom class loading"),
    (r"java/lang/reflect/Method",           "MEDIUM", "Reflection usage"),
    (r"java/lang/Runtime.*exec",            "HIGH",   "Shell command execution"),
    (r"ProcessBuilder",                     "HIGH",   "Native process execution"),
    # Crypto
    (r"javax/crypto/Cipher",                "MEDIUM", "Cryptographic operations"),
    (r"javax/crypto/SecretKey",             "MEDIUM", "Secret key usage"),
    # Network / data exfil
    (r"android/telephony/SmsManager",       "HIGH",   "SMS sending capability"),
    (r"android/telephony/TelephonyManager", "HIGH",   "Telephony access (IMEI, MSISDN)"),
    (r"java/net/Socket",                    "MEDIUM", "Raw socket communication"),
    (r"android/net/http",                   "LOW",    "HTTP networking"),
    # File/storage
    (r"android/content/ContentResolver",    "MEDIUM", "Content provider access"),
    (r"android/database/sqlite",            "LOW",    "SQLite database usage"),
    # Root / privilege escalation indicators
    (r"su\b",                               "HIGH",   "Possible root command execution"),
    (r"/system/bin/sh",                     "HIGH",   "Shell access"),
    (r"chmod\s+[0-9]+",                     "HIGH",   "File permission change"),
    (r"mount\s+-o",                         "HIGH",   "Filesystem mount attempt"),
    # Obfuscation hints
    (r"Base64\.decode",                     "MEDIUM", "Base64 decoding — possible obfuscation"),
    (r"new String\(.*Base64",               "MEDIUM", "Base64 string construction"),
    # Admin / device control
    (r"DevicePolicyManager",                "HIGH",   "Device policy / admin control"),
    (r"getSystemService.*ACCESSIBILITY",    "HIGH",   "Accessibility service access"),
    (r"KeyguardManager.*disableKeyguard",   "HIGH",   "Lock screen bypass"),
    # Contacts / location harvesting
    (r"ContactsContract\.CommonDataKinds",  "MEDIUM", "Contact data access"),
    (r"android\.location\.LocationManager", "MEDIUM", "Location manager access"),
]

# ── URL / IP regexes ────────────────────────────────────────────────────────────
URL_REGEX = re.compile(
    r'https?://[^\s\'"<>{}|\\^`\[\]]{5,}',
    re.IGNORECASE
)
IP_REGEX = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
DOMAIN_REGEX = re.compile(
    r'\b(?:[a-zA-Z0-9\-]+\.)+(?:com|net|org|io|xyz|ru|cn|info|biz|club|top|tk|ml|ga|cf|gq)\b',
    re.IGNORECASE
)


def _md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
class APKAnalyzer:
    """
    Main analyzer class.  Works in two modes:
      1. With androguard installed  → full DEX / manifest analysis
      2. Fallback (zip-based)       → partial manifest + file listing
    """

    def __init__(self, apk_path: str):
        self.apk_path = apk_path
        self.raw_bytes = open(apk_path, "rb").read()
        self.results: Dict[str, Any] = {}
        self._androguard_available = False

        try:
            from androguard.misc import AnalyzeAPK
            self._AnalyzeAPK = AnalyzeAPK
            self._androguard_available = True
        except ImportError:
            pass

    # ── Public entry point ───────────────────────────────────────────────────
    def analyze(self) -> Dict[str, Any]:
        if self._androguard_available:
            return self._analyze_with_androguard()
        else:
            return self._analyze_fallback()

    # ── Androguard path ──────────────────────────────────────────────────────
    def _analyze_with_androguard(self) -> Dict[str, Any]:
        apk_obj, dex_list, analysis = self._AnalyzeAPK(self.apk_path)

        # Basic metadata
        pkg        = apk_obj.get_package()
        version    = apk_obj.get_androidversion_name() or "N/A"
        ver_code   = apk_obj.get_androidversion_code() or "N/A"
        min_sdk    = apk_obj.get_min_sdk_version() or "N/A"
        target_sdk = apk_obj.get_target_sdk_version() or "N/A"
        permissions= list(apk_obj.get_permissions())
        activities = list(apk_obj.get_activities())
        services   = list(apk_obj.get_services())
        receivers  = list(apk_obj.get_receivers())
        providers  = list(apk_obj.get_providers())

        # Disassemble all DEX classes into one text blob for pattern matching
        dex_text = self._extract_dex_text(dex_list)

        return self._build_results(
            pkg, version, ver_code, min_sdk, target_sdk,
            permissions, activities, services, receivers, providers,
            dex_text
        )

    def _extract_dex_text(self, dex_list) -> str:
        lines = []
        for dex in dex_list:
            try:
                for cls in dex.get_classes():
                    lines.append(str(cls.get_name()))
                    for method in cls.get_methods():
                        lines.append(str(method.get_name()))
                        try:
                            code = method.get_code()
                            if code:
                                lines.append(str(code.get_bc()))
                        except Exception:
                            pass
            except Exception:
                pass
        return "\n".join(lines)

    # ── Fallback path (zip-based) ─────────────────────────────────────────────
    def _analyze_fallback(self) -> Dict[str, Any]:
        pkg = ver = ver_code = min_sdk = target_sdk = "N/A"
        permissions: List[str] = []
        activities: List[str]  = []
        services: List[str]    = []
        receivers: List[str]   = []
        providers: List[str]   = []
        dex_text = ""

        try:
            with zipfile.ZipFile(self.apk_path, "r") as z:
                names = z.namelist()

                # Parse AndroidManifest.xml (binary XML — limited text search)
                if "AndroidManifest.xml" in names:
                    raw_manifest = z.read("AndroidManifest.xml").decode("latin-1")
                    permissions = re.findall(
                        r'android\.permission\.[A-Z_]+', raw_manifest
                    )
                    permissions = sorted(set(permissions))

                # Collect strings from all DEX files
                dex_files = [n for n in names if n.endswith(".dex")]
                dex_chunks = []
                for df in dex_files:
                    raw = z.read(df).decode("latin-1")
                    dex_chunks.append(raw)
                dex_text = "\n".join(dex_chunks)

        except Exception:
            pass

        return self._build_results(
            pkg, ver, ver_code, min_sdk, target_sdk,
            permissions, activities, services, receivers, providers,
            dex_text
        )

    # ── Shared result builder ─────────────────────────────────────────────────
    def _build_results(
        self, pkg, version, ver_code, min_sdk, target_sdk,
        permissions, activities, services, receivers, providers,
        dex_text: str
    ) -> Dict[str, Any]:

        file_size_kb = len(self.raw_bytes) / 1024

        # Security analyses
        dangerous_perms  = self._check_dangerous_permissions(permissions)
        suspicious_apis  = self._find_suspicious_apis(dex_text)
        urls, ips        = self._extract_network_indicators(dex_text)
        risk_score, risk_level, warnings = self._calculate_risk(
            dangerous_perms, suspicious_apis, urls, ips, permissions
        )
        features         = self._extract_ml_features(permissions, dangerous_perms, suspicious_apis)

        return {
            # Metadata
            "package_name":    pkg,
            "version_name":    version,
            "version_code":    ver_code,
            "min_sdk":         min_sdk,
            "target_sdk":      target_sdk,
            "file_size_kb":    round(file_size_kb, 2),
            "md5":             _md5(self.raw_bytes),
            "sha256":          _sha256(self.raw_bytes),
            # Components
            "permissions":     sorted(set(permissions)),
            "activities":      activities,
            "services":        services,
            "receivers":       receivers,
            "providers":       providers,
            # Analysis
            "dangerous_permissions": dangerous_perms,
            "suspicious_apis":       suspicious_apis,
            "urls":                  urls,
            "ip_addresses":          ips,
            # Risk
            "risk_score":   risk_score,
            "risk_level":   risk_level,
            "warnings":     warnings,
            # ML features (dict)
            "ml_features":  features,
            # Meta flag
            "androguard_used": self._androguard_available,
        }

    # ── Permission analysis ───────────────────────────────────────────────────
    def _check_dangerous_permissions(self, permissions: List[str]) -> List[Dict]:
        found = []
        for perm in permissions:
            if perm in DANGEROUS_PERMISSIONS:
                severity, description = DANGEROUS_PERMISSIONS[perm]
                found.append({
                    "permission":  perm,
                    "severity":    severity,
                    "description": description,
                })
        return found

    # ── API pattern matching ──────────────────────────────────────────────────
    def _find_suspicious_apis(self, text: str) -> List[Dict]:
        found = []
        seen  = set()
        for pattern, severity, description in SUSPICIOUS_API_PATTERNS:
            matches = re.findall(pattern, text)
            if matches and pattern not in seen:
                seen.add(pattern)
                found.append({
                    "pattern":     pattern,
                    "severity":    severity,
                    "description": description,
                    "occurrences": len(matches),
                })
        return found

    # ── Network indicator extraction ──────────────────────────────────────────
    def _extract_network_indicators(self, text: str) -> Tuple[List[str], List[str]]:
        # Also scan raw bytes for URLs/IPs
        raw_str = self.raw_bytes.decode("latin-1")
        full_text = text + "\n" + raw_str

        urls = sorted(set(URL_REGEX.findall(full_text)))[:50]
        ips  = sorted(set(IP_REGEX.findall(full_text)))

        # Filter out common private / loopback IPs from IP count
        public_ips = [
            ip for ip in ips
            if not ip.startswith(("127.", "10.", "192.168.", "172.16."))
        ]
        return urls, public_ips

    # ── Risk scoring ──────────────────────────────────────────────────────────
    def _calculate_risk(
        self,
        dangerous_perms: List[Dict],
        suspicious_apis: List[Dict],
        urls: List[str],
        ips: List[str],
        all_permissions: List[str],
    ) -> Tuple[int, str, List[str]]:

        severity_weights = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
        score   = 0
        warnings: List[str] = []

        # Permissions
        for p in dangerous_perms:
            score += severity_weights.get(p["severity"], 0)
        if len(dangerous_perms) > 10:
            score += 15
            warnings.append(f"⚠️  Excessive dangerous permissions ({len(dangerous_perms)} found)")

        # APIs
        for a in suspicious_apis:
            score += severity_weights.get(a["severity"], 0)

        # Network indicators
        if len(ips) > 5:
            score += 10
            warnings.append(f"⚠️  Multiple hardcoded IP addresses ({len(ips)}) detected")
        if len(urls) > 20:
            score += 5
            warnings.append(f"⚠️  Large number of hardcoded URLs ({len(urls)}) found")

        # Specific high-risk combos
        perm_set = set(all_permissions)
        if (
            "android.permission.RECEIVE_SMS" in perm_set
            and "android.permission.INTERNET" in perm_set
        ):
            score += 15
            warnings.append("🔴 SMS intercept + INTERNET: classic banking-trojan combo")

        if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_set:
            score += 20
            warnings.append("🔴 Accessibility service binding: potential overlay / keylogger risk")

        if "android.permission.REQUEST_INSTALL_PACKAGES" in perm_set:
            score += 15
            warnings.append("🔴 Can silently install packages: dropper behaviour possible")

        if "android.permission.READ_LOGS" in perm_set:
            score += 10
            warnings.append("⚠️  Log reading permission: sensitive data disclosure risk")

        # Cap at 100
        score = min(score, 100)

        if score >= 70:
            level = "CRITICAL"
        elif score >= 45:
            level = "HIGH"
        elif score >= 25:
            level = "MEDIUM"
        elif score >= 10:
            level = "LOW"
        else:
            level = "SAFE"

        return score, level, warnings

    # ── ML feature vector ─────────────────────────────────────────────────────
    def _extract_ml_features(
        self,
        permissions: List[str],
        dangerous_perms: List[Dict],
        suspicious_apis: List[Dict],
    ) -> Dict[str, int]:
        perm_set = set(permissions)

        def has(p: str) -> int:
            return 1 if p in perm_set else 0

        high_count   = sum(1 for x in dangerous_perms if x["severity"] == "HIGH")
        medium_count = sum(1 for x in dangerous_perms if x["severity"] == "MEDIUM")
        api_high     = sum(1 for x in suspicious_apis  if x["severity"] == "HIGH")

        return {
            "num_permissions":          len(permissions),
            "num_dangerous_permissions": len(dangerous_perms),
            "num_high_permissions":     high_count,
            "num_medium_permissions":   medium_count,
            "num_suspicious_apis":      len(suspicious_apis),
            "num_high_apis":            api_high,
            "has_internet":             has("android.permission.INTERNET"),
            "has_sms_read":             has("android.permission.READ_SMS"),
            "has_sms_send":             has("android.permission.SEND_SMS"),
            "has_sms_receive":          has("android.permission.RECEIVE_SMS"),
            "has_camera":               has("android.permission.CAMERA"),
            "has_record_audio":         has("android.permission.RECORD_AUDIO"),
            "has_location_fine":        has("android.permission.ACCESS_FINE_LOCATION"),
            "has_read_contacts":        has("android.permission.READ_CONTACTS"),
            "has_read_phone_state":     has("android.permission.READ_PHONE_STATE"),
            "has_call_phone":           has("android.permission.CALL_PHONE"),
            "has_boot_completed":       has("android.permission.RECEIVE_BOOT_COMPLETED"),
            "has_install_packages":     has("android.permission.REQUEST_INSTALL_PACKAGES"),
            "has_device_admin":         has("android.permission.BIND_DEVICE_ADMIN"),
            "has_accessibility":        has("android.permission.BIND_ACCESSIBILITY_SERVICE"),
            "has_read_logs":            has("android.permission.READ_LOGS"),
            "has_write_settings":       has("android.permission.WRITE_SETTINGS"),
            "has_system_alert_window":  has("android.permission.SYSTEM_ALERT_WINDOW"),
            "has_disable_keyguard":     has("android.permission.DISABLE_KEYGUARD"),
        }
