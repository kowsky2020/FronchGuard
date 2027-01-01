'use strict';
// D413-E1: local unprivileged preparation. No signing credentials, no network,
// no writes outside D413-E1 and the selector's normal Cargo target folder.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const cp = require('node:child_process');
const assert = require('node:assert/strict');

const ROOT = path.resolve(__dirname, '..');
const SELECTOR = path.join(ROOT, 'D413-C-selector');
const TARGET = path.join(SELECTOR, 'target');
const RC8_DIR = path.join(ROOT, 'D409-stage-rc8-final');
const RC8_LAUNCHER = path.join(ROOT, 'D409-rc8-launcher-build', 'release', 'fg409-rc8.exe');
const OUT = path.join(__dirname, 'unsigned');
const KEY = '74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c';
const OLD_RELEASE = 'efdcc180e47debff8bc9cc28042cc0374f35383ac7cf98d0127b9d53d58feb7e';
const OLD_LAUNCHER = 'd3c6ece4d60dca92f47deb60eabb3dc0b12e13806296d6ba6d9152f28ff5f257';
const GUI = 'FronchGuardGuiRecoveryLab.exe';
const WORKER = 'FronchGuardLauncherWorker.exe';
const HEADER = 'FG-CLIENT-RELEASE-1\tLAB10-B\n';
const MAX_PE = 256 * 1024 * 1024;

function fail(message) { throw new Error(message); }
function requireThat(cond, message) { if (!cond) fail(message); }
function sha(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
function regular(file, max) {
    const a = fs.lstatSync(file);
    requireThat(a.isFile() && !a.isSymbolicLink() && a.size > 0 && a.size <= max,
        'Archivo no admitido: ' + file);
    const data = fs.readFileSync(file);
    const b = fs.lstatSync(file);
    requireThat(b.isFile() && !b.isSymbolicLink() && data.length === a.size &&
        a.size === b.size && a.mtimeMs === b.mtimeMs, 'Archivo modificado durante lectura: ' + file);
    return data;
}
function manifest(gui, worker) {
    return Buffer.from(HEADER + GUI + '\t' + gui.length + '\t' + sha(gui) + '\n' +
        WORKER + '\t' + worker.length + '\t' + sha(worker) + '\n', 'ascii');
}
function keyObject(raw) {
    requireThat(/^[a-f0-9]{64}$/.test(raw), 'Clave pública inválida');
    return crypto.createPublicKey({
        key: Buffer.concat([Buffer.from('302a300506032b6570032100','hex'), Buffer.from(raw,'hex')]),
        format:'der', type:'spki'
    });
}
function verifySigned(data, sig, gui, worker, key, pin) {
    requireThat(data.equals(manifest(gui,worker)), 'Manifiesto y binarios no coinciden');
    requireThat(sha(data) === pin, 'Identificador de publicación inesperado');
    requireThat(sig.length === 64 && crypto.verify(null,data,key,sig), 'Firma Ed25519 inválida');
}
function pe64(buf) {
    requireThat(buf.length >= 128 && buf.toString('ascii',0,2)==='MZ','Formato PE inválido');
    const offset = buf.readUInt32LE(0x3c);
    requireThat(offset >= 64 && offset + 26 <= buf.length &&
        buf.toString('hex',offset,offset+4)==='50450000' &&
        buf.readUInt16LE(offset+4)===0x8664 &&
        buf.readUInt16LE(offset+24)===0x20b,'Se esperaba ejecutable Windows x64');
}
function sources() {
    const expected = JSON.parse(regular(path.join(__dirname,'source-sha256.json'),65536));
    requireThat(Object.keys(expected).length === 65,'Inventario fuente inesperado');
    for (const [name,hash] of Object.entries(expected)) {
        requireThat(/^(Cargo\.(toml|lock)|(?:assets|client|protocol)\/[A-Za-z0-9_./-]+)$/.test(name)
            && !name.split('/').includes('..') && /^[0-9a-f]{64}$/.test(hash),'Ruta de inventario inválida');
        const got=sha(regular(path.join(SELECTOR,...name.split('/')), 16*1024*1024));
        requireThat(got===hash, 'Fuente distinta de D413-C3: ' + name);
    }
    // Cargo source and build inputs must be exactly those in the review.
    const walk = (dir, prefix) => {
        for (const item of fs.readdirSync(dir,{withFileTypes:true})) {
            const name=prefix+'/'+item.name;
            requireThat(!item.isSymbolicLink(),'Enlace no admitido: '+name);
            if(item.isDirectory()) walk(path.join(dir,item.name),name);
            else requireThat(item.isFile() && Object.hasOwn(expected,name),'Archivo fuente adicional: '+name);
        }
    };
    for(const part of ['assets','client','protocol']) walk(path.join(SELECTOR,part),part);
    return Object.keys(expected).length;
}
function baseline() {
    const launcher=regular(RC8_LAUNCHER,MAX_PE);
    requireThat(sha(launcher)===OLD_LAUNCHER,'Launcher RC8 no coincide');
    const gui=regular(path.join(RC8_DIR,GUI),MAX_PE);
    const worker=regular(path.join(RC8_DIR,WORKER),MAX_PE);
    const data=regular(path.join(RC8_DIR,'fg-release.tsv'),4096);
    const sig=regular(path.join(RC8_DIR,'fg-release.sig'),64);
    verifySigned(data,sig,gui,worker,keyObject(KEY),OLD_RELEASE);
    pe64(launcher); pe64(gui); pe64(worker);
    return {launcherHash:sha(launcher),guiHash:sha(gui),workerHash:sha(worker),worker,oldGui:gui};
}
function norm(value) {
    const p=path.resolve(value);
    return process.platform==='win32' ? p.toLowerCase() : p;
}
function cargo(args, test) {
    const flags=['--offline','--locked','-p','fronchguard-client','--bin','fronchguard-gui',
        '--features','central-d25,d16-tpm','--target-dir',TARGET,'--message-format=json-render-diagnostics'];
    const r=cp.spawnSync('cargo',[...args,...flags],{
        cwd:SELECTOR,env:{...process.env,FG_RELEASE_PUB_HEX:KEY},
        encoding:'utf8',maxBuffer:32*1024*1024,windowsHide:true,
        stdio:['ignore','pipe','inherit']
    });
    if(r.error) throw r.error;
    const artifacts=[];
    for(const line of (r.stdout||'').split(/\r?\n/)) {
        if(!line) continue;
        let data;
        try { data=JSON.parse(line); } catch { console.log(line); continue; }
        if(data.reason==='compiler-message' && data.message?.rendered) process.stdout.write(data.message.rendered);
        if(data.reason==='compiler-artifact' && data.target?.name==='fronchguard-gui' &&
            Boolean(data.profile?.test)===test && data.executable) artifacts.push(data.executable);
    }
    requireThat(r.status===0,'Cargo falló: '+r.status);
    requireThat(artifacts.length===1,'No se pudo identificar un único binario de Cargo');
    const exe=path.resolve(artifacts[0]);
    requireThat(norm(exe).startsWith(norm(TARGET)+path.sep) && exe.endsWith('.exe'),'Destino inesperado de Cargo');
    return exe;
}
function runTests(file) {
    const r=cp.spawnSync(file,['--test-threads=1','--nocapture'],{
        cwd:SELECTOR,encoding:'utf8',maxBuffer:16*1024*1024,windowsHide:true,
        stdio:['ignore','pipe','pipe']
    });
    if(r.error) throw r.error;
    process.stdout.write(r.stdout||'');
    process.stderr.write(r.stderr||'');
    const result=(r.stdout||'').match(/test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; (\d+) measured; (\d+) filtered out/);
    requireThat(r.status===0 && result && Number(result[1])>=54 && Number(result[2])===2 &&
        Number(result[3])===0 && Number(result[4])===0,'Pruebas incompletas o fallidas; no se prepara la publicación');
    return {passed:Number(result[1]),ignored:Number(result[2])};
}
function stage() {
    requireThat(process.platform==='win32','Ejecutar la preparación real en Windows');
    requireThat(!fs.existsSync(OUT),'Ya existe unsigned; no se sobrescribe');
    console.log('===== D413-E1: FUENTES Y RC8 =====');
    const count=sources();
    const before=baseline();
    console.log('SOURCE_FILES='+count);
    console.log('RC8_SIGNED_RELEASE='+OLD_RELEASE);
    console.log('RC8_LAUNCHER='+before.launcherHash);
    console.log('RC8_WORKER='+before.workerHash);
    console.log('===== PRUEBAS SELECTOR =====');
    const result=runTests(cargo(['test','--no-run'],true));
    console.log('===== BUILD SELECTOR =====');
    const exe=cargo(['build','--release','-j','3'],false);
    const expected=path.join(TARGET,'release','fronchguard-gui.exe');
    requireThat(norm(exe)===norm(expected),'Ubicación inesperada del selector');
    const gui=regular(exe,MAX_PE); pe64(gui);
    requireThat(sha(gui)!==before.guiHash,'El selector nuevo coincide con el antiguo');
    const after=baseline();
    requireThat(after.launcherHash===before.launcherHash && after.guiHash===before.guiHash &&
        after.workerHash===before.workerHash,'RC8 cambió durante la compilación');
    requireThat(sources()===count,'Fuentes cambiadas durante compilación');
    const data=manifest(gui,before.worker);
    requireThat(sha(data)!==OLD_RELEASE,'Publicación no cambió');
    // Create a new directory once. No signature, no secret, no production write.
    fs.mkdirSync(OUT);
    for(const [name,bytes] of [[GUI,gui],[WORKER,before.worker],['fg-release.tsv',data]])
        fs.writeFileSync(path.join(OUT,name),bytes,{flag:'wx'});
    requireThat(regular(path.join(OUT,GUI),MAX_PE).equals(gui) &&
        regular(path.join(OUT,WORKER),MAX_PE).equals(before.worker) &&
        regular(path.join(OUT,'fg-release.tsv'),4096).equals(data),'Staging distinto');
    requireThat(fs.readdirSync(OUT).sort().join('\n')===[GUI,WORKER,'fg-release.tsv'].sort().join('\n'),'Inventario no esperado');
    console.log('===== D413-E1 CANDIDATE UNSIGNED =====');
    console.log('TESTS='+result.passed+' passed, '+result.ignored+' ignored');
    console.log('SELECTOR_SIZE='+gui.length+' SELECTOR_SHA256='+sha(gui));
    console.log('WORKER_SIZE='+before.worker.length+' WORKER_SHA256='+before.workerHash);
    console.log('RELEASE_ID='+sha(data));
    console.log('RC8_PRESERVED='+after.launcherHash);
    console.log('UNSIGNED: '+OUT);
    console.log('No ejecutar, firmar ni publicar hasta revisar E2.');
}
function selftest() {
    const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
    const gui=Buffer.from('inert gui fixture'),worker=Buffer.from('inert worker fixture');
    const m=manifest(gui,worker),sig=crypto.sign(null,m,privateKey),id=sha(m);
    const pub=publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
    verifySigned(m,sig,gui,worker,keyObject(pub),id);
    assert.throws(()=>verifySigned(m,sig,Buffer.from('altered'),worker,keyObject(pub),id));
    assert.throws(()=>verifySigned(m,sig,gui,Buffer.from('altered'),keyObject(pub),id));
    assert.throws(()=>verifySigned(m,Buffer.alloc(64),gui,worker,keyObject(pub),id));
    assert.throws(()=>verifySigned(m,sig,gui,worker,keyObject(pub),'0'.repeat(64)));
    assert.throws(()=>verifySigned(m,sig,gui,worker,keyObject(KEY),id));
    assert.throws(()=>verifySigned(Buffer.concat([m,Buffer.from('\n')]),sig,gui,worker,keyObject(pub),id));
    assert.throws(()=>pe64(gui));
    const fixture=Buffer.alloc(128);
    fixture.write('MZ',0,'ascii');fixture.writeUInt32LE(64,0x3c);
    fixture.writeUInt32LE(0x4550,64);fixture.writeUInt16LE(0x8664,68);fixture.writeUInt16LE(0x20b,88);
    pe64(fixture);
    fixture.writeUInt16LE(0x14c,68);assert.throws(()=>pe64(fixture));
    console.log('D413-E1 SELFTEST OK: canonical manifest, signature, pins, tamper, PE architecture. Inert fixtures only.');
}
try {
    const arg=process.argv.slice(2);
    if(arg.length!==1) fail('Uso: node prepare.cjs selftest | check | stage');
    if(arg[0]==='selftest') selftest();
    else if(arg[0]==='check') {
        const count=sources(), b=baseline();
        console.log('D413-E1 PREFLIGHT OK');
        console.log('SOURCE_FILES='+count);
        console.log('RC8_RELEASE='+OLD_RELEASE+' RC8_LAUNCHER='+b.launcherHash);
        console.log('RC8_WORKER_SHA256='+b.workerHash);
    } else if(arg[0]==='stage') stage();
    else fail('Comando desconocido');
} catch(e) {
    console.error('D413-E1 STOP: '+e.message);
    process.exitCode=1;
}
