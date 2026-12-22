# -*- coding: utf-8 -*-
"""构建 X100s Pro 一键临时 Root 适配版：ecj → D8(含 Shizuku API) → aapt2 → v2 签名 → 校验。"""
import io, os, struct, sys, zipfile, hashlib, shutil, subprocess

sys.path.insert(0, '/data/workspace/neo8')
from build_v2 import build_zip, make_v2_block
from axml_inject import Axml, find_subtree

ROOT = '/data/workspace'
B = os.path.join(ROOT, 'onetap_v3')
TOOLS = os.path.join(ROOT, 'neo8', 'tools')
SHIZUKU = os.path.join(ROOT, 'shizuku', 'jars')
OUT = os.path.join(ROOT, 'X100sPro_一键临时Root_适配版.apk')
BASE = os.path.join(B, 'base.apk')
CLASSES, DEXDIR, ASSETS = os.path.join(B, 'classes'), os.path.join(B, 'dex'), os.path.join(B, 'assets')
VCODE, VNAME = '3000', '3.0.0-ONETAP'


def run(cmd):
    print('+', ' '.join(cmd[:6]) + (' ...' if len(cmd) > 6 else ''))
    subprocess.check_call(cmd)


def compile_dex():
    for d in (CLASSES, DEXDIR):
        if os.path.exists(d): shutil.rmtree(d)
        os.makedirs(d)
    cp = [os.path.join(TOOLS, 'android-all.jar'),
          os.path.join(SHIZUKU, 'api.jar'), os.path.join(SHIZUKU, 'aidl.jar'),
          os.path.join(SHIZUKU, 'provider.jar'), os.path.join(SHIZUKU, 'shared.jar')]
    srcs = []
    for dp, dn, fn in os.walk(os.path.join(B, 'src')):
        for f in fn:
            if f.endswith('.java'): srcs.append(os.path.join(dp, f))
    srcs.sort()
    print('sources:', len(srcs))
    run(['java', '-jar', os.path.join(TOOLS, 'ecj.jar'),
         '-source', '1.8', '-target', '1.8', '-encoding', 'UTF-8',
         '-nowarn', '-proc:none', '-cp', ':'.join(cp), '-d', CLASSES] + srcs)
    # 把 Shizuku API / AIDL 类一起打进 dex（Gradle 的 implementation 依赖等价物）
    for j in ('api.jar', 'aidl.jar', 'provider.jar'):
        shutil.copy(os.path.join(SHIZUKU, j), os.path.join(CLASSES, '_' + j))
    subprocess.check_call(['bash', '-c',
                           'cd %s && for j in _*.jar; do unzip -oq "$j" -d .; rm -f "$j"; done' % CLASSES])
    classes = [os.path.join(dp, f) for dp, dn, fn in os.walk(CLASSES)
               for f in fn if f.endswith('.class')]
    print('class files:', len(classes))
    run(['java', '-cp', os.path.join(TOOLS, 'r8.jar'), 'com.android.tools.r8.D8',
         '--lib', os.path.join(TOOLS, 'android-all.jar'),
         '--min-api', '24', '--output', DEXDIR] + classes)
    dex = open(os.path.join(DEXDIR, 'classes.dex'), 'rb').read()
    for k in (b'Lcom/x100spro/onetap/MainActivity;', b'Lcom/x100spro/onetap/OneTap;',
              b'Lcom/x100spro/onetap/Shell;', b'Lcom/x100spro/onetap/OtaPackage;',
              b'Lcom/x100spro/onetap/BootImage;', b'Lcom/x100spro/onetap/Kallsyms;',
              b'Lcom/x100spro/onetap/MiniJson;', b'Lcom/x100spro/onetap/Btf;',
              b'Lcom/x100spro/onetap/KallsymsFinder;',
              b'Lcom/x100spro/onetap/WacomCalib;', b'Lcom/x100spro/onetap/Calibrator;',
              b'Lrikka/shizuku/Shizuku;'):
        assert k in dex, k
    print('dex:', len(dex), 'bytes, 11 own classes + Shizuku API  ✔')
    return dex


def link_base():
    if os.path.exists(BASE): os.remove(BASE)
    run([os.path.join(TOOLS, 'aapt2'), 'link', '-o', BASE,
         '-I', os.path.join(TOOLS, 'android-all.jar'),
         '--manifest', os.path.join(B, 'AndroidManifest.xml'),
         '-A', ASSETS,
         '--min-sdk-version', '24', '--target-sdk-version', '34',
         '--version-code', VCODE, '--version-name', VNAME])
    z = zipfile.ZipFile(BASE)
    names = z.namelist()
    print('base entries:', len(names))
    for n in ('AndroidManifest.xml', 'resources.arsc', 'assets/payload/wacom/ek-w1-uid0-6.6',
              'assets/payload/ek-calib', 'assets/payload/fam/ek-core-uid0-6.1',
              'assets/stage/ksu_stage.sh', 'assets/about.txt', 'assets/payload_info.txt',
              'assets/GPL-2.0.txt', 'assets/NOTICE.txt', 'assets/SHA256SUMS.txt'):
        assert n in names, n


def sign_and_verify(dex):
    src = zipfile.ZipFile(BASE)
    entries, cd, eocd, cd_start = build_zip(src, {}, {'classes.dex': (dex, zipfile.ZIP_STORED)})
    block, cert_der = make_v2_block(cd_start, entries, cd, eocd)
    eo = bytearray(eocd)
    struct.pack_into('<I', eo, 16, cd_start + len(block))
    apk = entries + block + cd + bytes(eo)
    open(OUT, 'wb').write(apk)
    print('\noutput:', OUT, '\nsize:', len(apk))
    print('sha256:', hashlib.sha256(apk).hexdigest())
    print('signer cert sha256:', hashlib.sha256(cert_der).hexdigest()[:24])

    z = zipfile.ZipFile(io.BytesIO(apk))
    assert z.testzip() is None
    assert z.read('classes.dex') == dex
    assert b'APK Sig Block 42' in apk
    # 所有 assets 逐字节一致（尤其是第三方载荷）
    for dp, dn, fn in os.walk(ASSETS):
        for f in fn:
            p = os.path.join(dp, f)
            rel = 'assets/' + os.path.relpath(p, ASSETS).replace(os.sep, '/')
            assert z.read(rel) == open(p, 'rb').read(), rel
    for i in z.infolist():
        if i.compress_type == zipfile.ZIP_STORED:
            off = i.header_offset + 30 + len(i.filename.encode()) + len(i.extra)
            assert off % 4 == 0, (i.filename, off)
    print('zip / v2 / all assets byte-identical / 4-byte alignment  ✔')

    a = Axml(z.read('AndroidManifest.xml'))
    ns = a.nodes()
    pkg, label, vc, launchers = None, None, None, []
    for i, x in enumerate(ns):
        if x['kind'] != 'START': continue
        if x['sname'] == 'manifest':
            for at in x['attrs']:
                if a.s(at['name']) == 'package': pkg = a.s(at['raw'])
                if a.s(at['name']) == 'versionCode': vc = at['data']
        if x['sname'] == 'application':
            for at in x['attrs']:
                if a.s(at['name']) == 'label': label = a.s(at['raw'])
        if x['sname'] == 'activity':
            e = find_subtree(ns, i)
            vals = [a.s(at['raw']) for k in ns[i:e + 1] for at in k['attrs']
                    if k['sname'] in ('action', 'category') and a.s(at['name']) == 'name']
            if 'android.intent.action.MAIN' in vals and 'android.intent.category.LAUNCHER' in vals:
                launchers.append([a.s(at['raw']) for at in x['attrs']
                                  if a.s(at['name']) == 'name'][0])
    print('package:', pkg, '| label:', label, '| versionCode:', vc, '| launchers:', launchers)
    assert pkg == 'com.x100spro.onetap' and vc == int(VCODE)
    assert launchers and launchers[0] in ('.MainActivity', 'com.x100spro.onetap.MainActivity')
    print('\nALL CHECKS OK')


if __name__ == '__main__':
    dex = compile_dex()
    link_base()
    sign_and_verify(dex)
