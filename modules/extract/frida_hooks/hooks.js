// Modul 3: Frida hooks (Peran B), untuk Frida 16.x (Java bridge bawaan).
//
// Setiap panggilan API yang di-hook dikirim lewat send({type: "hook", category, api, args}).
// sandbox_worker.py memberi cap waktu UTC dari sisi host lalu menulisnya ke hooks.log (§4.3).
//
// category: network, dns, file, sms, contacts, device_id, location, crypto, prefs, exec,
//           reflection, dex_load

"use strict";

var MAX_PER_API = 150;      // cegah banjir event dari API yang dipanggil terus-menerus
var MAX_STR = 600;
var counts = {};

function clip(v) {
  if (v === null || v === undefined) return null;
  var s;
  try { s = String(v); } catch (e) { s = "<?>"; }
  return s.length > MAX_STR ? s.substring(0, MAX_STR) + "...(" + s.length + ")" : s;
}

function hex(bytes, max) {
  if (!bytes) return null;
  var n = Math.min(bytes.length, max || 64), out = "";
  for (var i = 0; i < n; i++) out += ("0" + (bytes[i] & 0xff).toString(16)).slice(-2);
  return bytes.length > n ? out + "..." : out;
}

var dumping = false;        // true saat hook sendiri menulis file dump (jangan dicatat sebagai aktivitas sampel)
var dumpSeq = 0;

function emit(category, api, args) {
  if (dumping) return;
  counts[api] = (counts[api] || 0) + 1;
  if (counts[api] > MAX_PER_API) return;
  send({ type: "hook", category: category, api: api, args: args || {} });
}

// Hook semua overload sebuah method. mapArgs(argsArray, self, ret) -> objek args untuk dicatat.
function hookAll(className, method, category, mapArgs, opts) {
  opts = opts || {};
  var C;
  try { C = Java.use(className); } catch (e) { return; }
  if (!C[method]) return;
  C[method].overloads.forEach(function (ov) {
    ov.implementation = function () {
      var args = Array.prototype.slice.call(arguments);
      var ret = ov.apply(this, arguments);
      try {
        var mapped = mapArgs ? mapArgs(args, this, ret) : {};
        if (mapped !== false) emit(category, className + "." + method, mapped);
      } catch (e) { /* jangan pernah membuat aplikasi crash karena hook */ }
      return ret;
    };
  });
}

Java.perform(function () {
  // ------------------------------------------------------------------ jaringan
  hookAll("java.net.URL", "$init", "network", function (a, self) { return { url: clip(self.toString()) }; });
  hookAll("java.net.URL", "openConnection", "network", function (a, self) { return { url: clip(self.toString()) }; });
  hookAll("java.net.HttpURLConnection", "setRequestMethod", "network", function (a, self) {
    return { method: clip(a[0]), url: clip(self.getURL()) };
  });
  hookAll("okhttp3.OkHttpClient", "newCall", "network", function (a) {
    return { url: clip(a[0].url()), method: clip(a[0].method()) };
  });
  hookAll("java.net.Socket", "connect", "network", function (a) { return { address: clip(a[0]) }; });
  hookAll("android.webkit.WebView", "loadUrl", "network", function (a) { return { url: clip(a[0]) }; });
  hookAll("android.webkit.WebView", "addJavascriptInterface", "network", function (a) {
    return { interface_name: clip(a[1]), object: clip(a[0] ? a[0].getClass().getName() : null) };
  });

  // ------------------------------------------------------------------ DNS
  hookAll("java.net.InetAddress", "getByName", "dns", function (a) { return { host: clip(a[0]) }; });
  hookAll("java.net.InetAddress", "getAllByName", "dns", function (a) { return { host: clip(a[0]) }; });

  // ------------------------------------------------------------------ SMS
  hookAll("android.telephony.SmsManager", "sendTextMessage", "sms", function (a) {
    return { to: clip(a[0]), text: clip(a[2]) };
  });
  hookAll("android.telephony.SmsManager", "sendMultipartTextMessage", "sms", function (a) {
    return { to: clip(a[0]), parts: clip(a[2]) };
  });
  hookAll("android.telephony.SmsMessage", "getMessageBody", "sms", function (a, self, ret) {
    return { body: clip(ret), from: clip(self.getOriginatingAddress()) };
  });

  // ------------------------------------------------------------------ content provider (SMS / kontak / log panggilan)
  hookAll("android.content.ContentResolver", "query", "contacts", function (a) {
    var uri = clip(a[0]);
    if (!uri) return false;
    var cat = uri.indexOf("content://sms") === 0 || uri.indexOf("content://mms") === 0 ? "sms"
      : uri.indexOf("contacts") >= 0 ? "contacts"
      : uri.indexOf("call_log") >= 0 ? "contacts" : null;
    if (!cat) return false;
    emit(cat, "android.content.ContentResolver.query", { uri: uri });
    return false;  // sudah di-emit dengan kategori yang tepat
  });

  // ------------------------------------------------------------------ ID perangkat
  ["getDeviceId", "getImei", "getMeid", "getSubscriberId", "getLine1Number", "getSimSerialNumber",
   "getNetworkOperatorName", "getSimOperator"].forEach(function (m) {
    hookAll("android.telephony.TelephonyManager", m, "device_id", function (a, self, ret) { return { value: clip(ret) }; });
  });
  hookAll("android.provider.Settings$Secure", "getString", "device_id", function (a, self, ret) {
    return a[1] === "android_id" ? { name: "android_id", value: clip(ret) } : false;
  });
  hookAll("android.accounts.AccountManager", "getAccounts", "device_id", function () { return {}; });

  // ------------------------------------------------------------------ lokasi
  hookAll("android.location.LocationManager", "getLastKnownLocation", "location", function (a) { return { provider: clip(a[0]) }; });
  hookAll("android.location.LocationManager", "requestLocationUpdates", "location", function (a) { return { provider: clip(a[0]) }; });

  // ------------------------------------------------------------------ file & preferences
  hookAll("java.io.FileOutputStream", "$init", "file", function (a) { return { path: clip(a[0]) }; });
  hookAll("java.io.File", "delete", "file", function (a, self) { return { path: clip(self.getAbsolutePath()) }; });
  hookAll("android.app.SharedPreferencesImpl$EditorImpl", "putString", "prefs", function (a) {
    return { key: clip(a[0]), value: clip(a[1]) };
  });

  // ------------------------------------------------------------------ eksekusi & kode dinamis
  hookAll("java.lang.Runtime", "exec", "exec", function (a) { return { command: clip(a[0]) }; });
  hookAll("java.lang.ProcessBuilder", "start", "exec", function (a, self) { return { command: clip(self.command()) }; });
  // Payload yang dimuat dinamis disalin ke folder data aplikasi; worker menariknya lewat adb (root).
  // Dropper biasanya menghapus file payload setelah dimuat, jadi salinan harus dibuat di dalam hook.
  function dumpTarget() {
    var pkg = Java.use("android.app.ActivityThread").currentPackageName();
    dumpSeq += 1;
    return "/data/data/" + pkg + "/fp_dump_" + dumpSeq + ".dex";
  }
  function dumpBuffers(bufs) {
    var FOS = Java.use("java.io.FileOutputStream");
    var out = [];
    bufs.forEach(function (bb) {
      var dst = dumpTarget();
      dumping = true;
      try {
        var d = bb.duplicate();
        d.rewind();
        var ch = FOS.$new(dst).getChannel();
        var n = ch.write(d);
        ch.close();
        out.push({ dumped: dst, size: n });
      } catch (e) { out.push({ dump_error: clip(e) }); }
      dumping = false;
    });
    return out;
  }
  function dumpFile(src) {
    var dst = dumpTarget();
    dumping = true;
    try {
      var FIS = Java.use("java.io.FileInputStream"), FOS = Java.use("java.io.FileOutputStream");
      var inCh = FIS.$new(src).getChannel(), outCh = FOS.$new(dst).getChannel();
      var n = inCh.transferTo(0, inCh.size(), outCh);
      inCh.close(); outCh.close();
      return { dumped: dst, size: n };
    } catch (e) { return { dump_error: clip(e) }; }
    finally { dumping = false; }
  }
  hookAll("dalvik.system.DexClassLoader", "$init", "dex_load", function (a) {
    // dexPath bisa berisi beberapa file dipisah ":" (kadang diawali ":" kosong, seperti pada Cerberus)
    var parts = String(a[0]).split(":").filter(function (p) { return p.length > 0; });
    return { path: clip(a[0]), dumps: parts.map(function (p) { return dumpFile(p); }) };
  });
  hookAll("dalvik.system.InMemoryDexClassLoader", "$init", "dex_load", function (a) {
    var bufs = [];
    var first = a[0];
    if (first && first.length !== undefined && typeof first !== "string") {
      for (var i = 0; i < first.length; i++) bufs.push(first[i]);    // ByteBuffer[] (API 29+)
    } else if (first) {
      bufs.push(first);                                               // ByteBuffer
    }
    return { source: "memory", dumps: dumpBuffers(bufs) };
  });
  hookAll("dalvik.system.DexFile", "loadDex", "dex_load", function (a) {
    var d = dumpFile(String(a[0]));
    return { path: clip(a[0]), dumped: d.dumped, size: d.size };
  });
  hookAll("java.lang.System", "loadLibrary", "dex_load", function (a) { return { library: clip(a[0]) }; });
  hookAll("java.lang.reflect.Method", "invoke", "reflection", function (a, self) {
    var cls = clip(self.getDeclaringClass().getName());
    if (/^(java|javax|android|androidx|kotlin|com\.android|dalvik)\./.test(cls)) return false;  // abaikan framework
    return { method: cls + "." + clip(self.getName()) };
  });

  // ------------------------------------------------------------------ kripto
  hookAll("javax.crypto.Cipher", "getInstance", "crypto", function (a) { return { transformation: clip(a[0]) }; });
  hookAll("javax.crypto.spec.SecretKeySpec", "$init", "crypto", function (a) {
    return { algorithm: clip(a[a.length - 1]), key_hex: hex(a[0], 64) };
  });
  hookAll("javax.crypto.Cipher", "doFinal", "crypto", function (a, self, ret) {
    return { algorithm: clip(self.getAlgorithm()), input_hex: a.length ? hex(a[0], 48) : null, output_hex: hex(ret, 48) };
  });

  // ------------------------------------------------------------------ bypass SSL pinning (supaya HTTPS terbaca)
  try {
    var Pinner = Java.use("okhttp3.CertificatePinner");
    Pinner.check.overloads.forEach(function (ov) { ov.implementation = function () {}; });
  } catch (e) {}
  try {
    var TMI = Java.use("com.android.org.conscrypt.TrustManagerImpl");
    TMI.verifyChain.implementation = function (untrusted) { return untrusted; };
  } catch (e) {}

  send({ type: "ready" });
});

// ------------------------------------------------------------------ native (libc)
// Malware sering membuka koneksi dari kode native (.so) yang tidak lewat API Java.
// Hook ini berjalan di proses aplikasi, jadi semua yang tercatat pasti berasal dari sampel.
function sockaddrToIp(sa) {
  var family = sa.readU16();
  if (family === 2) {            // AF_INET
    var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
    var b = sa.add(4).readByteArray(4);
    var u = new Uint8Array(b);
    return { ip: u[0] + "." + u[1] + "." + u[2] + "." + u[3], port: port };
  }
  if (family === 10) {           // AF_INET6, hanya bentuk IPv4-mapped (::ffff:a.b.c.d)
    var port6 = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
    var u6 = new Uint8Array(sa.add(8).readByteArray(16));
    if (u6[10] === 0xff && u6[11] === 0xff) {
      return { ip: u6[12] + "." + u6[13] + "." + u6[14] + "." + u6[15], port: port6 };
    }
  }
  return null;
}

try {
  var gai = Module.findExportByName("libc.so", "getaddrinfo");
  if (gai) {
    Interceptor.attach(gai, {
      onEnter: function (args) {
        if (!args[0].isNull()) emit("dns", "libc.getaddrinfo", { host: clip(args[0].readCString()) });
      }
    });
  }
  var conn = Module.findExportByName("libc.so", "connect");
  if (conn) {
    Interceptor.attach(conn, {
      onEnter: function (args) {
        try {
          var a = sockaddrToIp(args[1]);
          if (a && a.ip.indexOf("127.") !== 0) emit("network", "libc.connect", { address: a.ip + ":" + a.port });
        } catch (e) {}
      }
    });
  }
} catch (e) {}
