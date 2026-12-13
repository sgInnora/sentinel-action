/**
 * BLE Hardware Wallet Monitor — Innora-Sentinel
 *
 * Universal BLE monitoring script for hardware wallet apps
 * (imKey/Ledger/Trezor/OneKey/CoolWallet).
 *
 * Hooks:
 *   - BluetoothGatt.writeCharacteristic (TX to device)
 *   - BluetoothGattCallback.onCharacteristicChanged (RX from device)
 *   - BluetoothDevice.createBond (pairing initiation)
 *   - onServicesDiscovered (GATT service enumeration)
 *   - KeyAgreement.generateSecret (ECDH shared secret)
 *   - Cipher.doFinal (encryption/decryption)
 *   - BluetoothGattCallback.onConnectionStateChange
 *
 * Usage:
 *   frida -U -l ble_hw_wallet_monitor.js -f <package>
 *   frida -U -l ble_hw_wallet_monitor.js <pid>
 */

'use strict';

function hexDump(arr) {
    if (!arr) return '<null>';
    var hex = '';
    for (var i = 0; i < arr.length; i++) {
        hex += ('0' + (arr[i] & 0xff).toString(16)).slice(-2) + ' ';
    }
    return hex.trim();
}

function ts() {
    return new Date().toISOString().substr(11, 12);
}

Java.perform(function () {
    console.log('='.repeat(60));
    console.log('[Sentinel] BLE Hardware Wallet Monitor v1.0');
    console.log('[Sentinel] Timestamp: ' + new Date().toISOString());
    console.log('='.repeat(60));

    // ─── 1. Connection State ───────────────────────────────

    try {
        var GattCb = Java.use('android.bluetooth.BluetoothGattCallback');
        GattCb.onConnectionStateChange.implementation = function (gatt, status, newState) {
            var states = {0: 'DISCONNECTED', 2: 'CONNECTED'};
            var dev = gatt.getDevice();
            console.log('[' + ts() + '][BLE-CONN] ' +
                        'Device=' + dev.getName() + ' ' +
                        'MAC=' + dev.getAddress() + ' ' +
                        'State=' + (states[newState] || newState) + ' ' +
                        'Status=' + status);
            this.onConnectionStateChange(gatt, status, newState);
        };
    } catch (e) {
        console.log('[WARN] Cannot hook onConnectionStateChange: ' + e);
    }

    // ─── 2. Service Discovery ──────────────────────────────

    try {
        var GattCb2 = Java.use('android.bluetooth.BluetoothGattCallback');
        GattCb2.onServicesDiscovered.implementation = function (gatt, status) {
            console.log('[' + ts() + '][BLE-SVC] Services discovered (status=' + status + ')');
            var services = gatt.getServices();
            var iter = services.iterator();
            while (iter.hasNext()) {
                var svc = iter.next();
                var svcUuid = svc.getUuid().toString();
                console.log('  [SVC] ' + svcUuid);
                var chars = svc.getCharacteristics().iterator();
                while (chars.hasNext()) {
                    var c = chars.next();
                    var props = c.getProperties();
                    var propStr = [];
                    if (props & 0x01) propStr.push('BROADCAST');
                    if (props & 0x02) propStr.push('READ');
                    if (props & 0x04) propStr.push('WRITE_NO_RSP');
                    if (props & 0x08) propStr.push('WRITE');
                    if (props & 0x10) propStr.push('NOTIFY');
                    if (props & 0x20) propStr.push('INDICATE');
                    console.log('    [CHR] ' + c.getUuid().toString() +
                                ' Props=[' + propStr.join('|') + ']');
                }
            }
            this.onServicesDiscovered(gatt, status);
        };
    } catch (e) {
        console.log('[WARN] Cannot hook onServicesDiscovered: ' + e);
    }

    // ─── 3. GATT Write (TX to HW Wallet) ──────────────────

    try {
        var BtGatt = Java.use('android.bluetooth.BluetoothGatt');
        var writeOverloads = BtGatt.writeCharacteristic.overloads;
        writeOverloads.forEach(function (overload) {
            overload.implementation = function () {
                var char = arguments[0];
                var uuid = char.getUuid().toString();
                var value = char.getValue();
                console.log('[' + ts() + '][BLE-TX] UUID=' + uuid +
                            ' Len=' + (value ? value.length : 0) +
                            ' Data=' + hexDump(value));
                return overload.apply(this, arguments);
            };
        });
    } catch (e) {
        console.log('[WARN] Cannot hook writeCharacteristic: ' + e);
    }

    // ─── 4. GATT Changed (RX from HW Wallet) ──────────────

    try {
        var GattCb3 = Java.use('android.bluetooth.BluetoothGattCallback');
        // API < 33
        try {
            GattCb3.onCharacteristicChanged.overload(
                'android.bluetooth.BluetoothGatt',
                'android.bluetooth.BluetoothGattCharacteristic'
            ).implementation = function (gatt, char) {
                var uuid = char.getUuid().toString();
                var value = char.getValue();
                console.log('[' + ts() + '][BLE-RX] UUID=' + uuid +
                            ' Len=' + (value ? value.length : 0) +
                            ' Data=' + hexDump(value));
                this.onCharacteristicChanged(gatt, char);
            };
        } catch (e2) { /* API 33+ uses different overload */ }
    } catch (e) {
        console.log('[WARN] Cannot hook onCharacteristicChanged: ' + e);
    }

    // ─── 5. Bond/Pairing ──────────────────────────────────

    try {
        var BtDev = Java.use('android.bluetooth.BluetoothDevice');
        BtDev.createBond.overload().implementation = function () {
            console.log('[' + ts() + '][BLE-BOND] createBond ' +
                        'Device=' + this.getName() + ' ' +
                        'MAC=' + this.getAddress() + ' ' +
                        'Type=' + this.getType());
            return this.createBond();
        };
    } catch (e) {
        console.log('[WARN] Cannot hook createBond: ' + e);
    }

    try {
        var BtDev2 = Java.use('android.bluetooth.BluetoothDevice');
        BtDev2.setPin.overload('[B').implementation = function (pin) {
            console.log('[' + ts() + '][BLE-PIN] setPin ' +
                        'Device=' + this.getName() + ' ' +
                        'PIN=' + hexDump(pin));
            return this.setPin(pin);
        };
    } catch (e) { /* setPin may not exist */ }

    // ─── 6. ECDH Key Agreement ────────────────────────────

    try {
        var KA = Java.use('javax.crypto.KeyAgreement');
        KA.generateSecret.overload('[B').implementation = function (buf) {
            var result = this.generateSecret(buf);
            console.log('[' + ts() + '][ECDH] SharedSecret (first 32B)=' +
                        hexDump(buf).substring(0, 96) + '...');
            return result;
        };
    } catch (e) { /* KeyAgreement may not be used */ }

    try {
        var KA2 = Java.use('javax.crypto.KeyAgreement');
        KA2.generateSecret.overload().implementation = function () {
            var result = this.generateSecret();
            console.log('[' + ts() + '][ECDH] SharedSecret (first 32B)=' +
                        hexDump(result).substring(0, 96) + '...');
            return result;
        };
    } catch (e) { /* overload may not exist */ }

    // ─── 7. Cipher Operations ─────────────────────────────

    try {
        var Cipher = Java.use('javax.crypto.Cipher');
        Cipher.doFinal.overload('[B').implementation = function (input) {
            var result = this.doFinal(input);
            var algo = this.getAlgorithm();
            console.log('[' + ts() + '][CIPHER] Algo=' + algo +
                        ' InLen=' + input.length +
                        ' OutLen=' + result.length +
                        ' In=' + hexDump(input).substring(0, 64) +
                        (input.length > 21 ? '...' : '') +
                        ' Out=' + hexDump(result).substring(0, 64) +
                        (result.length > 21 ? '...' : ''));
            return result;
        };
    } catch (e) { /* Cipher may not be hooked */ }

    console.log('[Sentinel] All hooks installed. Monitoring BLE traffic...');
});
