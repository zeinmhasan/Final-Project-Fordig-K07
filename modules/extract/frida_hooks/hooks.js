// Modul 3: Frida hooks (Peran B)
//
// Setiap panggilan API yang di-hook dikirim lewat send() sebagai satu objek,
// lalu dynamic_runner.py menulisnya ke hooks.log (JSONL), satu baris per event.
//
// Format WAJIB (PEMBAGIAN_TUGAS.md §4.3):
//   {"ts_utc": "2026-12-11T08:35:12Z", "category": "network",
//    "api": "java.net.URL.openConnection", "args": {"url": "http://..."}, "pid": 1234}
//
// category valid: network, dns, file, sms, contacts, device_id, location,
//                 crypto, prefs, exec, reflection, dex_load

"use strict";

function utcNow() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function safeStr(val, maxLen) {
    maxLen = maxLen || 300;
    if (val === null || val === undefined) {
        return "";
    }
    try {
        var s = String(val);
        return s.length > maxLen ? s.substring(0, maxLen) + "..." : s;
    } catch (e) {
        return "<unprintable>";
    }
}

function emit(category, api, args) {
    try {
        send({
            ts_utc: utcNow(),
            category: category,
            api: api,
            args: args || {},
            pid: Process.id
        });
    } catch (e) {
        // jangan sampai error logging menghentikan aplikasi target
    }
}

function safeHook(name, fn) {
    try {
        fn();
    } catch (e) {
        // class/method bisa tidak ada di APK tertentu (mis. okhttp3) — lewati dengan aman
    }
}

Java.perform(function () {
    // ------------------------------------------------------------------ 1. NETWORK & DNS
    safeHook("URL.openConnection", function () {
        var URL = Java.use("java.net.URL");
        var isNet = function (u) {
            return /^(https?|ftp|wss?):\/\//i.test(u);
        };
        URL.openConnection.overload().implementation = function () {
            var u = safeStr(this.toString());
            if (isNet(u)) {
                emit("network", "java.net.URL.openConnection", { url: u });
            }
            return this.openConnection();
        };
        URL.openConnection.overload("java.net.Proxy").implementation = function (proxy) {
            var u = safeStr(this.toString());
            if (isNet(u)) {
                emit("network", "java.net.URL.openConnection", {
                    url: u,
                    proxy: safeStr(proxy)
                });
            }
            return this.openConnection(proxy);
        };
    });

    safeHook("HttpURLConnection.connect", function () {
        var HttpURLConnection = Java.use("java.net.HttpURLConnection");
        HttpURLConnection.setRequestMethod.implementation = function (method) {
            emit("network", "java.net.HttpURLConnection.setRequestMethod", {
                url: safeStr(this.getURL()),
                method: safeStr(method)
            });
            return this.setRequestMethod(method);
        };
    });

    safeHook("okhttp3.OkHttpClient.newCall", function () {
        var OkHttpClient = Java.use("okhttp3.OkHttpClient");
        OkHttpClient.newCall.implementation = function (request) {
            try {
                emit("network", "okhttp3.OkHttpClient.newCall", {
                    url: safeStr(request.url().toString()),
                    method: safeStr(request.method())
                });
            } catch (e) {
                emit("network", "okhttp3.OkHttpClient.newCall", { request: safeStr(request) });
            }
            return this.newCall(request);
        };
    });

    safeHook("java.net.Socket", function () {
        var Socket = Java.use("java.net.Socket");
        Socket.$init.overload("java.lang.String", "int").implementation = function (host, port) {
            emit("network", "java.net.Socket.<init>", { host: safeStr(host), port: port });
            return this.$init(host, port);
        };
        Socket.connect.overload("java.net.SocketAddress", "int").implementation = function (endpoint, timeout) {
            emit("network", "java.net.Socket.connect", { endpoint: safeStr(endpoint), timeout: timeout });
            return this.connect(endpoint, timeout);
        };
    });

    safeHook("InetAddress.getByName", function () {
        var InetAddress = Java.use("java.net.InetAddress");
        InetAddress.getByName.overload("java.lang.String").implementation = function (host) {
            emit("dns", "java.net.InetAddress.getByName", { host: safeStr(host) });
            return this.getByName(host);
        };
        InetAddress.getAllByName.overload("java.lang.String").implementation = function (host) {
            emit("dns", "java.net.InetAddress.getAllByName", { host: safeStr(host) });
            return this.getAllByName(host);
        };
    });

    // ------------------------------------------------------------------ 2. SMS, CONTACTS, DEVICE ID, LOCATION
    safeHook("SmsManager.sendTextMessage", function () {
        var SmsManager = Java.use("android.telephony.SmsManager");
        SmsManager.sendTextMessage.overload(
            "java.lang.String", "java.lang.String", "java.lang.String",
            "android.app.PendingIntent", "android.app.PendingIntent"
        ).implementation = function (dest, scAddr, text, sentIntent, deliveryIntent) {
            emit("sms", "android.telephony.SmsManager.sendTextMessage", {
                destination: safeStr(dest),
                text: safeStr(text, 160)
            });
            return this.sendTextMessage(dest, scAddr, text, sentIntent, deliveryIntent);
        };
    });

    safeHook("ContentResolver.query", function () {
        var ContentResolver = Java.use("android.content.ContentResolver");
        var logQuery = function (uri) {
            var u = safeStr(uri);
            var lower = u.toLowerCase();
            if (lower.indexOf("sms") !== -1 || lower.indexOf("mms") !== -1) {
                emit("sms", "android.content.ContentResolver.query", { uri: u });
            } else if (lower.indexOf("contact") !== -1 || lower.indexOf("call_log") !== -1) {
                emit("contacts", "android.content.ContentResolver.query", { uri: u });
            }
        };
        ContentResolver.query.overload(
            "android.net.Uri", "[Ljava.lang.String;", "java.lang.String",
            "[Ljava.lang.String;", "java.lang.String"
        ).implementation = function (uri, proj, sel, selArgs, sort) {
            logQuery(uri);
            return this.query(uri, proj, sel, selArgs, sort);
        };
        ContentResolver.query.overload(
            "android.net.Uri", "[Ljava.lang.String;", "android.os.Bundle",
            "android.os.CancellationSignal"
        ).implementation = function (uri, proj, queryArgs, signal) {
            logQuery(uri);
            return this.query(uri, proj, queryArgs, signal);
        };
    });

    safeHook("TelephonyManager", function () {
        var TM = Java.use("android.telephony.TelephonyManager");
        ["getDeviceId", "getImei", "getSubscriberId", "getLine1Number", "getSimSerialNumber"].forEach(function (m) {
            safeHook("TelephonyManager." + m, function () {
                if (TM[m] && TM[m].overload()) {
                    TM[m].overload().implementation = function () {
                        emit("device_id", "android.telephony.TelephonyManager." + m, {});
                        return this[m]();
                    };
                }
            });
        });
    });

    safeHook("Settings.Secure.getString", function () {
        var Secure = Java.use("android.provider.Settings$Secure");
        Secure.getString.overload("android.content.ContentResolver", "java.lang.String").implementation = function (cr, name) {
            if (name === "android_id") {
                emit("device_id", "android.provider.Settings$Secure.getString", { name: "android_id" });
            }
            return this.getString(cr, name);
        };
    });

    safeHook("LocationManager", function () {
        var LM = Java.use("android.location.LocationManager");
        LM.getLastKnownLocation.overload("java.lang.String").implementation = function (provider) {
            emit("location", "android.location.LocationManager.getLastKnownLocation", { provider: safeStr(provider) });
            return this.getLastKnownLocation(provider);
        };
        LM.requestLocationUpdates.overload(
            "java.lang.String", "long", "float", "android.location.LocationListener"
        ).implementation = function (provider, minTime, minDist, listener) {
            emit("location", "android.location.LocationManager.requestLocationUpdates", {
                provider: safeStr(provider),
                minTime: minTime
            });
            return this.requestLocationUpdates(provider, minTime, minDist, listener);
        };
    });

    // ------------------------------------------------------------------ 3. FILE & SHARED PREFERENCES
    safeHook("FileOutputStream", function () {
        var FOS = Java.use("java.io.FileOutputStream");
        FOS.$init.overload("java.io.File", "boolean").implementation = function (file, append) {
            var p = safeStr(file ? file.getAbsolutePath() : "");
            if (p && p.indexOf("/proc/") === -1 && p.indexOf("/dev/") === -1) {
                emit("file", "java.io.FileOutputStream.<init>", { path: p, append: !!append });
            }
            return this.$init(file, append);
        };
        FOS.$init.overload("java.lang.String", "boolean").implementation = function (name, append) {
            var p = safeStr(name);
            if (p && p.indexOf("/proc/") === -1 && p.indexOf("/dev/") === -1) {
                emit("file", "java.io.FileOutputStream.<init>", { path: p, append: !!append });
            }
            return this.$init(name, append);
        };
    });

    safeHook("SharedPreferences.Editor", function () {
        var EditorImpl = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
        EditorImpl.putString.implementation = function (key, value) {
            emit("prefs", "android.content.SharedPreferences$Editor.putString", {
                key: safeStr(key),
                value: safeStr(value, 120)
            });
            return this.putString(key, value);
        };
    });

    // ------------------------------------------------------------------ 4. EXEC, DEX LOAD, REFLECTION, CRYPTO
    safeHook("Runtime.exec", function () {
        var Runtime = Java.use("java.lang.Runtime");
        Runtime.exec.overload("java.lang.String").implementation = function (cmd) {
            emit("exec", "java.lang.Runtime.exec", { cmd: safeStr(cmd) });
            return this.exec(cmd);
        };
        Runtime.exec.overload("[Ljava.lang.String;").implementation = function (cmds) {
            var joined = [];
            for (var i = 0; i < cmds.length; i++) {
                joined.push(safeStr(cmds[i], 80));
            }
            emit("exec", "java.lang.Runtime.exec", { cmd: joined.join(" ") });
            return this.exec(cmds);
        };
    });

    safeHook("DexClassLoader", function () {
        var DCL = Java.use("dalvik.system.DexClassLoader");
        DCL.$init.implementation = function (dexPath, optDir, libPath, parent) {
            emit("dex_load", "dalvik.system.DexClassLoader.<init>", {
                dexPath: safeStr(dexPath),
                optDir: safeStr(optDir)
            });
            return this.$init(dexPath, optDir, libPath, parent);
        };
    });

    safeHook("Cipher.getInstance", function () {
        var Cipher = Java.use("javax.crypto.Cipher");
        Cipher.getInstance.overload("java.lang.String").implementation = function (transformation) {
            emit("crypto", "javax.crypto.Cipher.getInstance", { transformation: safeStr(transformation) });
            return this.getInstance(transformation);
        };
    });
});
