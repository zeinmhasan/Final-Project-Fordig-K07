// Modul 3: Frida hooks (Peran B)
//
// Setiap panggilan API yang di-hook dikirim lewat send() sebagai satu objek,
// lalu dynamic_runner.py menulisnya ke hooks.log (JSONL), satu baris per event.
//
// Format WAJIB (PEMBAGIAN_TUGAS.md §4.3):
//   {"ts_utc": "2026-12-11T08:35:12Z", "category": "network",
//    "api": "java.net.URL.openConnection", "args": {"url": "http://..."}, "pid": 1234}
//
// category: network, dns, file, sms, contacts, device_id, location,
//           crypto, prefs, exec, reflection, dex_load
//
// Contoh helper:
//
// function emit(category, api, args) {
//   send({ ts_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
//          category: category, api: api, args: args, pid: Process.id });
// }
//
// Java.perform(function () {
//   // TODO Peran B: hook URL, HttpURLConnection, okhttp3, Socket, InetAddress,
//   //               SmsManager, TelephonyManager, ContentResolver.query, LocationManager,
//   //               FileOutputStream, SharedPreferences, Runtime.exec, DexClassLoader, Cipher
// });
