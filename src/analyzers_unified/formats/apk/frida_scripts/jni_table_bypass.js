/**
 * JNI Table Anti-Tamper Bypass v13 — Innora-Sentinel
 *
 * Bypasses System.exit() called from native anti-tamper/integrity checks
 * by patching the JNI function table entries directly using mprotect.
 *
 * Technique:
 *   1. Get JavaVM → JNIEnv → JNI function table via JNI_GetCreatedJavaVMs
 *   2. Use mprotect() to make the function table page writable
 *   3. Patch GetStaticMethodID (index 113) to capture "exit" method lookups
 *   4. Patch CallStaticVoidMethodA (index 143) to block System.exit()
 *   5. Use Interceptor.attach on varargs variants (CSVM, CSVMV)
 *
 * Advantages over Interceptor.replace:
 *   - No recursive call issues (saved original pointers, not table entries)
 *   - Works with anti-tamper that runs in VM interpreters (e.g., libnmtk.so)
 *   - Frida connection stays stable (no trampoline corruption)
 *
 * Verified: imToken 2.18.0 on ARM32, Android 16
 *   - Anti-tamper path: NativeUtil → libnmtk.so → vmInterpret → JNI::CSVMA → System.exit(-6)
 *   - App alive 360+ seconds with bypass active
 *
 * Usage:
 *   1. Inject frida-gadget into APK (System.loadLibrary in <clinit>)
 *   2. Load this script via frida.attach(pid).create_script(code).load()
 *   3. App will bypass all System.exit() calls through JNI
 *
 * Note: Java.perform() is NOT compatible with this bypass on some devices/versions.
 *       Use btsnoop_hci for BLE capture instead of Java-level hooks.
 */
'use strict';
console.log('[*] JNI Table Bypass v13 loading...');

var mprotectFn = new NativeFunction(
    Module.findExportByName('libc.so', 'mprotect'),
    'int', ['pointer', 'uint', 'int']
);
var PAGE_SIZE = 4096;
var PROT_RW = 3; // PROT_READ|PROT_WRITE

function makeWritable(addr, size) {
    var pageStart = addr.and(ptr(PAGE_SIZE - 1).not());
    var pageEnd = addr.add(size).add(PAGE_SIZE - 1).and(ptr(PAGE_SIZE - 1).not());
    var len = pageEnd.sub(pageStart).toUInt32();
    var ret = mprotectFn(pageStart, len, PROT_RW);
    if (ret !== 0) console.log('[-] mprotect failed for ' + addr);
    return ret === 0;
}

// === Get JNIEnv via JavaVM ===
var jniGCJV = Module.findExportByName('libart.so', 'JNI_GetCreatedJavaVMs');
var getVMs = new NativeFunction(jniGCJV, 'int', ['pointer', 'int', 'pointer']);
var vmBuf = Memory.alloc(Process.pointerSize);
var countBuf = Memory.alloc(4);
getVMs(vmBuf, 1, countBuf);
var javaVM = vmBuf.readPointer();

var vmTable = javaVM.readPointer();
var attachFunc = vmTable.add(4 * Process.pointerSize).readPointer();
var attachThread = new NativeFunction(attachFunc, 'int', ['pointer', 'pointer', 'pointer']);
var envBuf = Memory.alloc(Process.pointerSize);
attachThread(javaVM, envBuf, ptr(0));
var env = envBuf.readPointer();
var funcTable = env.readPointer();

var PS = Process.pointerSize;

// === Save original function pointers ===
var gsmiSlot = funcTable.add(113 * PS);   // GetStaticMethodID
var csvmaSlot = funcTable.add(143 * PS);  // CallStaticVoidMethodA

var origGSMI = gsmiSlot.readPointer();
var origCSVMA = csvmaSlot.readPointer();

var fnOrigGSMI = new NativeFunction(origGSMI, 'pointer', ['pointer', 'pointer', 'pointer', 'pointer']);
var fnOrigCSVMA = new NativeFunction(origCSVMA, 'void', ['pointer', 'pointer', 'pointer', 'pointer']);

// === State ===
var exitMids = {};
var blockCount = 0;

// === Hook GetStaticMethodID — capture "exit" lookups ===
var hookGSMI = new NativeCallback(function(env, clazz, name, sig) {
    var result = fnOrigGSMI(env, clazz, name, sig);
    try {
        if (name.readUtf8String() === 'exit') {
            exitMids[result.toString()] = true;
            console.log('[!] exit methodID captured: ' + result);
        }
    } catch(e) {}
    return result;
}, 'pointer', ['pointer', 'pointer', 'pointer', 'pointer']);

// === Hook CallStaticVoidMethodA — block System.exit ===
var hookCSVMA = new NativeCallback(function(env, clazz, methodID, args) {
    if (exitMids[methodID.toString()]) {
        blockCount++;
        console.log('[!!!] System.exit BLOCKED #' + blockCount + ' — skipped');
        return;
    }
    fnOrigCSVMA(env, clazz, methodID, args);
}, 'void', ['pointer', 'pointer', 'pointer', 'pointer']);

// === Patch JNI table ===
makeWritable(gsmiSlot, PS);
gsmiSlot.writePointer(hookGSMI);
console.log('[+] Patched GetStaticMethodID (index 113)');

makeWritable(csvmaSlot, PS);
csvmaSlot.writePointer(hookCSVMA);
console.log('[+] Patched CallStaticVoidMethodA (index 143)');

// === Hook varargs variants via Interceptor (PC→LR skip) ===
var libart = Process.getModuleByName('libart.so');
libart.enumerateSymbols().forEach(function(s) {
    if (s.name.indexOf('JNIILb0EE20CallStaticVoidMethod') !== -1 &&
        s.name.indexOf('MethodA') === -1 && s.name.indexOf('MethodV') === -1) {
        Interceptor.attach(s.address, {
            onEnter: function(a) {
                if (exitMids[a[2].toString()]) {
                    console.log('[!!!] CallStaticVoidMethod(exit) → skip');
                    this.context.pc = this.context.lr;
                }
            }
        });
        console.log('[+] Hooked CallStaticVoidMethod (varargs)');
    }
    if (s.name.indexOf('JNIILb0EE21CallStaticVoidMethodV') !== -1) {
        Interceptor.attach(s.address, {
            onEnter: function(a) {
                if (exitMids[a[2].toString()]) {
                    console.log('[!!!] CallStaticVoidMethodV(exit) → skip');
                    this.context.pc = this.context.lr;
                }
            }
        });
        console.log('[+] Hooked CallStaticVoidMethodV (va_list)');
    }
});

console.log('[+] JNI Table Bypass v13 ACTIVE!');
console.log('[*] All System.exit() calls via JNI will be blocked.');
