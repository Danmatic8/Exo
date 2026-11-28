/*
 * Template Frida (Frida 16+) — instrumentation dynamique.
 *
 *   frida -l frida_hook.js -f ./binaire                  (Linux / Windows, lance le binaire)
 *   frida -U -l frida_hook.js -f com.example.app         (Android, via USB/émulateur)
 *
 * Adresses : Ghidra donne une adresse avec base 0x100000 (PIE) ou 0x400000.
 * -> offset = adresse_ghidra - base_ghidra ; puis Module.base + offset (voir addr()).
 */

const MOD = Process.enumerateModules()[0];          // binaire principal
const GHIDRA_BASE = ptr("0x100000");                 // <-- base d'image dans Ghidra
function addr(ghidraAddr) { return MOD.base.add(ptr(ghidraAddr).sub(GHIDRA_BASE)); }

console.log(`[*] ${MOD.name} chargé à ${MOD.base}`);

// 1) Espionner les comparaisons de la libc (souvent suffisant !)
for (const fn of ["strcmp", "strncmp", "memcmp"]) {
    const p = Module.findExportByName(null, fn);
    if (!p) continue;
    Interceptor.attach(p, {
        onEnter(args) {
            try {
                const n = fn === "strcmp" ? 64 : Math.min(args[2].toInt32(), 128);
                console.log(`[${fn}] ${args[0].readCString(n)}  <->  ${args[1].readCString(n)}`);
            } catch (e) { /* pointeurs non lisibles */ }
        }
    });
}

// 2) Hook d'une fonction interne (ex : decrypt_chunk), lecture du buffer à la sortie
const TARGET = null; // addr("0x101234");
if (TARGET) {
    Interceptor.attach(TARGET, {
        onEnter(args) {
            this.out = args[0];                       // on mémorise le pointeur de sortie
            console.log("[enter] arg0=" + args[0] + " arg1=" + args[1]);
        },
        onLeave(retval) {
            console.log(hexdump(this.out, { length: 64 }));
            // ou : console.log(this.out.readUtf8String());
            // ou : retval.replace(1);   // forcer « mot de passe correct »
        }
    });
}

// 3) Anti-debug : forcer ptrace() à réussir
const pt = Module.findExportByName(null, "ptrace");
if (pt) Interceptor.replace(pt, new NativeCallback(() => 0, "long", ["int", "int", "pointer", "pointer"]));

// 4) Android / Java (décommenter si APK)
/*
Java.perform(() => {
    const C = Java.use("com.example.app.Checker");
    C.check.implementation = function (s) {
        const r = this.check(s);
        console.log("check(" + s + ") = " + r);
        return true;                       // bypass
    };
    // lire une clé calculée à l'exécution :
    // console.log(C.getKey.call(C));
});
*/
