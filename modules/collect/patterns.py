"""Pola & daftar acuan untuk analisis statis dan deteksi (Peran A).

Dipakai bersama oleh modules.collect.static_scanner dan modules.detect.*.
"""
from __future__ import annotations

import ipaddress
import re

# ------------------------------------------------------------------ permission
# Permission "dangerous" (runtime) + permission khusus yang sering disalahgunakan malware.
DANGEROUS_PERMISSIONS = {
    # SMS & telepon
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH",
    "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS", "ANSWER_PHONE_CALLS", "ADD_VOICEMAIL", "USE_SIP",
    # data pribadi
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS", "READ_CALENDAR", "WRITE_CALENDAR",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "CAMERA", "RECORD_AUDIO", "BODY_SENSORS", "ACTIVITY_RECOGNITION",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
    # permission khusus yang berbahaya
    "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
    "BIND_NOTIFICATION_LISTENER_SERVICE", "REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES",
    "WRITE_SETTINGS", "PACKAGE_USAGE_STATS", "QUERY_ALL_PACKAGES", "READ_PRIVILEGED_PHONE_STATE",
    "INSTALL_PACKAGES", "DELETE_PACKAGES", "CHANGE_COMPONENT_ENABLED_STATE", "BIND_VPN_SERVICE",
}

# Permission yang hampir selalu berarti risiko tinggi pada aplikasi tak dikenal
HIGH_RISK_PERMISSIONS = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
    "SYSTEM_ALERT_WINDOW", "BIND_NOTIFICATION_LISTENER_SERVICE",
    "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS", "INSTALL_PACKAGES",
}


def short_perm(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def is_dangerous(name: str) -> bool:
    return name.startswith("android.permission.") and short_perm(name) in DANGEROUS_PERMISSIONS


# ------------------------------------------------------------------ network
URL_RE = re.compile(r"""(?i)\b(?:https?|wss?|ftp)://[^\s"'<>\\^`{|}\x00-\x1f]{3,}""")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HOSTNAME_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})$", re.I)

# TLD yang dikenali untuk string domain "telanjang" (tanpa http://). Dibatasi supaya
# nama class Java seperti com.example.Foo tidak dianggap domain.
COMMON_TLDS = {
    "com", "net", "org", "info", "biz", "io", "co", "me", "xyz", "top", "online", "site", "club", "app",
    "dev", "live", "shop", "store", "link", "click", "pw", "cc", "tk", "ml", "ga", "cf", "gq", "su", "ws",
    "ru", "cn", "ir", "kr", "jp", "br", "vn", "tr", "ua", "de", "uk", "us", "fr", "nl", "pl", "in", "my",
    "sg", "hk", "tw", "id", "icu", "cyou", "buzz", "fun", "vip", "work", "host", "space", "website", "tech",
}

# Domain "berisik": bawaan framework/standar, bukan indikator.
NOISE_DOMAINS = {
    "schemas.android.com", "www.w3.org", "w3.org", "ns.adobe.com", "xmlpull.org", "www.xmlpull.org",
    "purl.org", "json-schema.org", "xml.org", "www.apache.org", "apache.org", "xml.apache.org",
    "schemas.xmlsoap.org", "schemas.microsoft.com", "www.example.com", "example.com", "example.org",
    "localhost", "issuetracker.google.com", "developer.android.com", "source.android.com",
    "github.com", "www.github.com", "goo.gl", "play.google.com", "www.google.com", "google.com",
    "www.slf4j.org", "slf4j.org", "www.bouncycastle.org", "javax.xml.xmlconstants",
}
NOISE_SUFFIXES = (".w3.org", ".apache.org", ".android.com", ".googlesource.com", ".xmlsoap.org")

# Lalu lintas bawaan OS Android saat emulator menyala (bukan dari sampel).
ANDROID_OS_NOISE = {
    "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients1.google.com",
    "clients3.google.com", "clients4.google.com", "android.clients.google.com", "time.android.com",
    "pool.ntp.org", "www.google.com", "play.googleapis.com", "mtalk.google.com",
    "android.googleapis.com", "www.gstatic.com", "update.googleapis.com", "dl.google.com",
}

# Trafik latar belakang OS/Google Play Services di emulator (iklan, analitik, sinkronisasi).
# Dipakai Detect untuk atribusi: kalau tidak terbukti dari proses aplikasi, dianggap latar.
OS_BACKGROUND_SUFFIXES = (
    "google.com", "googleapis.com", "gstatic.com", "android.com", "doubleclick.net",
    "googleadservices.com", "googletagmanager.com", "googlesyndication.com", "google-analytics.com",
    "app-measurement.com", "youtube.com", "ytimg.com", "googlevideo.com", "ggpht.com",
    "googleusercontent.com", "gvt1.com", "gvt2.com", "gvt3.com", "googletagservices.com",
)


def is_os_background(host: str) -> bool:
    h = host.lower().strip(".")
    return h in ANDROID_OS_NOISE or any(h == d or h.endswith("." + d) for d in OS_BACKGROUND_SUFFIXES)


# Domain populer: kalau HANYA muncul statis (tidak dihubungi), risikonya rendah.
WELL_KNOWN_DOMAINS = (
    "google.", "googleapis.com", "gstatic.com", "youtube.com", "facebook.com", "fb.com", "instagram.com",
    "twitter.com", "x.com", "amazon.", "ebay.", "bing.com", "yandex.", "duckduckgo.com", "brave.com",
    "qwant.com", "wikipedia.org", "microsoft.com", "apple.com", "github.com", "jetbrains.com",
    "mozilla.org", "cloudflare.com", "firebase.google.com", "crashlytics.com", "openfoodfacts.org",
    "openbeautyfacts.org", "openpetfoodfacts.org", "whatsapp.com", "linkedin.com",
)

# TLD yang sering dipakai infrastruktur malware (murah/gratis)
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "pw", "icu", "cyou", "buzz", "su", "click",
                   "work", "rest", "monster", "sbs", "cfd", "zip", "mov", "shop", "online", "site", "live",
                   "fun", "lol", "bond", "vip", "quest"}

# Kanal eksfiltrasi umum pada malware Android
EXFIL_CHANNELS = {
    "api.telegram.org": "Telegram Bot API",
    "discord.com": "Discord webhook", "discordapp.com": "Discord webhook",
    "hooks.slack.com": "Slack webhook",
    "firebaseio.com": "Firebase Realtime Database",
    "pastebin.com": "Pastebin", "ngrok.io": "ngrok tunnel", "ngrok-free.app": "ngrok tunnel",
    "trycloudflare.com": "Cloudflare tunnel", "000webhostapp.com": "hosting gratis",
}


def is_well_known(host: str) -> bool:
    h = host.lower()
    return any(h == d or h.endswith("." + d) or (d.endswith(".") and (h.startswith(d) or f".{d}" in h))
               for d in WELL_KNOWN_DOMAINS)


def looks_random(host: str) -> bool:
    """Label domain yang tampak dibuat acak (pola DGA / domain sekali pakai), mis. sortv3s9hcjlfag9n.shop."""
    for label in host.lower().split(".")[:-1]:
        letters = [c for c in label if c.isalpha()]
        digits = sum(c.isdigit() for c in label)
        if len(label) >= 10 and letters:
            vowels = sum(c in "aeiou" for c in letters) / len(letters)
            if (digits >= 2 and vowels < 0.35) or vowels < 0.15:
                return True
    return False


def tld_of(host: str) -> str:
    return host.rsplit(".", 1)[-1].lower()


def exfil_channel(host: str) -> str | None:
    h = host.lower()
    for d, name in EXFIL_CHANNELS.items():
        if h == d or h.endswith("." + d):
            return name
    return None


def is_noise_domain(host: str) -> bool:
    h = host.lower().strip(".")
    return h in NOISE_DOMAINS or h.endswith(NOISE_SUFFIXES)


def host_of(url: str) -> str | None:
    m = re.match(r"(?i)^[a-z]+://(?:[^@/]*@)?(\[[^\]]+\]|[^:/?#]+)", url)
    return m.group(1).lower().strip("[]") if m else None


def clean_url(url: str) -> str:
    """Buang tanda baca di ujung yang biasanya ikut terambil dari teks."""
    return url.rstrip(").,;:!?'\"]>")


# Akar nama package Java/Android: "android.widget.Space" bukan domain.
JAVA_ROOTS = {"android", "androidx", "java", "javax", "kotlin", "kotlinx", "dalvik", "junit", "sun", "libcore"}
# string utuh "com.tencent.mm.xyz" hampir selalu nama package/class, bukan hostname
PACKAGE_ROOTS = JAVA_ROOTS | {"com", "org"}


def is_valid_host(host: str) -> bool:
    return bool(HOSTNAME_RE.match(host)) or bool(IPV4_RE.fullmatch(host))


def is_bare_domain(s: str) -> bool:
    """String utuh yang berbentuk domain (bukan nama class Java)."""
    if s != s.lower():  # nama class Java mengandung huruf besar (android.widget.Space)
        return False
    m = HOSTNAME_RE.match(s)
    return bool(m) and m.group(1) in COMMON_TLDS and s.split(".", 1)[0] not in PACKAGE_ROOTS


def is_interesting_ip(s: str) -> bool:
    """IP publik yang masuk akal sebagai indikator (bukan nomor versi, OID, atau alamat khusus)."""
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    if not ip.is_global:
        return False
    octets = [int(o) for o in s.split(".")]
    if all(o < 10 for o in octets) and len(set(octets)) > 1:  # 1.2.3.4 / 2.0.0.1 = nomor versi (8.8.8.8 tetap lolos)
        return False
    if octets[0] <= 2 and octets[1] < 40:  # OID ASN.1 (2.5.29.14, 1.3.101.110) mirip IPv4
        return False
    if octets[3] in (0, 255):  # alamat jaringan/broadcast (100.128.0.0): tabel rentang IP di library, bukan host
        return False
    return True


# ------------------------------------------------------------------ secrets
SECRET_PATTERNS = [
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("firebase_url", re.compile(r"\bhttps?://[a-z0-9-]+\.firebaseio\.com\b", re.I)),
    ("firebase_storage", re.compile(r"\b[a-z0-9-]+\.appspot\.com\b", re.I)),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("discord_webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Z0-9/]+", re.I)),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

# ------------------------------------------------------------------ API sensitif (dari string DEX)
# (kategori hook, class descriptor DEX, nama method). Dianggap ada kalau class & method
# sama-sama muncul di tabel string DEX: petunjuk statis, bukan bukti eksekusi.
SENSITIVE_APIS = [
    ("sms", "Landroid/telephony/SmsManager;", "sendTextMessage"),
    ("sms", "Landroid/telephony/SmsManager;", "sendMultipartTextMessage"),
    ("sms", "Landroid/telephony/SmsMessage;", "createFromPdu"),
    ("device_id", "Landroid/telephony/TelephonyManager;", "getDeviceId"),
    ("device_id", "Landroid/telephony/TelephonyManager;", "getImei"),
    ("device_id", "Landroid/telephony/TelephonyManager;", "getSubscriberId"),
    ("device_id", "Landroid/telephony/TelephonyManager;", "getLine1Number"),
    ("device_id", "Landroid/telephony/TelephonyManager;", "getSimSerialNumber"),
    ("location", "Landroid/location/LocationManager;", "getLastKnownLocation"),
    ("location", "Landroid/location/LocationManager;", "requestLocationUpdates"),
    ("exec", "Ljava/lang/Runtime;", "exec"),
    ("exec", "Ljava/lang/ProcessBuilder;", "start"),
    ("dex_load", "Ldalvik/system/DexClassLoader;", "<init>"),
    ("dex_load", "Ldalvik/system/InMemoryDexClassLoader;", "<init>"),
    ("dex_load", "Ldalvik/system/PathClassLoader;", "<init>"),
    ("reflection", "Ljava/lang/reflect/Method;", "invoke"),
    ("crypto", "Ljavax/crypto/Cipher;", "doFinal"),
    ("contacts", "Landroid/provider/ContactsContract$CommonDataKinds$Phone;", "CONTENT_URI"),
    ("network", "Ljava/net/HttpURLConnection;", "connect"),
    ("network", "Lokhttp3/OkHttpClient;", "newCall"),
    ("network", "Ljava/net/Socket;", "<init>"),
    ("file", "Landroid/app/admin/DevicePolicyManager;", "lockNow"),
    ("exec", "Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction"),
    ("exec", "Landroid/view/accessibility/AccessibilityNodeInfo;", "performAction"),
]

# String yang menandakan packer / proteksi kode
PACKER_HINTS = {
    "libjiagu": "Qihoo 360 Jiagu", "libsecexe": "Bangcle", "libsecmain": "Bangcle",
    "libDexHelper": "SecNeo", "libtup": "Tencent Legu", "libshell": "Tencent Legu",
    "libprotectClass": "Ijiami", "libexec.so": "Ijiami", "libapkprotect": "APKProtect",
    "libdexjni": "Baidu", "libbaiduprotect": "Baidu", "libnqshield": "NQ Shield",
    "libmobisec": "Alibaba", "libsgmain": "Alibaba", "libapssec": "Apsalar",
}
