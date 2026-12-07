import sys, json, os
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
import importlib.util
spec = importlib.util.spec_from_file_location('g', 'tmp/gate_shell_apk.py')
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
biz = json.load(open('tmp/_calib_biz60.json', encoding='utf-8'))
FW = ('android.', 'androidx.', 'com.google.android.', 'org.chromium.', 'io.flutter.',
      'dalvik.', 'java.', 'kotlin.', 'kotlinx.')
targets = [r for r in biz if r['biz_unit'] == 0]
out = []
for r in targets:
    apk = os.path.join('corpus', 'android', r['apk'])
    d = g.cli('cli-jeb', 'apk', {'binary': apk, 'timeout': 900})
    p = g.payload(d)
    pkg = str(p.get('package_name') or '')
    app = str(p.get('application_name') or '')
    cf = str(p.get('component_factory') or '')
    main = str(p.get('main_activity') or '')
    def cls(x): return bool(x) and x.startswith(pkg + '.')
    def fw(x): return any(x.startswith(f) for f in FW)
    out.append(dict(apk=r['apk'], pkg=pkg, app=app, cf=cf, main=main,
                    app_own=cls(app), cf_own=cls(cf), app_fw=fw(app), cf_fw=fw(cf),
                    main_own=cls(main)))
    print('%-42s app=%-42s own=%-5s fw=%-5s' % (r['apk'][:42], app[:42], cls(app), fw(app)))
    print('%-42s cf =%-42s own=%-5s fw=%-5s main_own=%s' % ('', cf[:42], cls(cf), fw(cf), cls(main)))
json.dump(out, open('tmp/_calib_app7.json', 'w'), ensure_ascii=False, indent=1)
print('--- 触发「app 和 cf 都不在自身包内且都不是框架」的:', 
      sum(1 for o in out if not o['app_own'] and not o['app_fw'] and not o['cf_own'] and not o['cf_fw']))
print('--- 触发「cf 不在自身包内且不是框架」的:',
      sum(1 for o in out if o['cf'] and not o['cf_own'] and not o['cf_fw']))
