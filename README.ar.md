# Cloak Panel

لوحة محلية للإخفاء ومحو الأثر على جهاز Parrot OS شخصي. واجهة ثنائية اللغة —
العربية (RTL، افتراضية) والإنجليزية — مع مفتاح تبديل داخل التطبيق، وواجهة API
على loopback فقط، وبلا أي تتبّع أو إرسال بيانات.

- **الإصدار:** 1.0.0
- **المؤلف:** Dev313station
- **الترخيص:** [MIT](LICENSE)
- **English:** [README.md](README.md)

> استخدمها فقط على أنظمة وشبكات تملكها أو لديك إذن كتابي باختبارها. «محو الأثر»
> أداة تُنتج دليلاً للعمل المخبري المصرّح به، وليست وعداً بمحوٍ جنائي نهائي.

## ما الذي تتحكّم به اللوحة؟

| الوحدة | ما تفعله | الأدوات |
|---|---|---|
| WireGuard + kill-switch | تشغيل/إيقاف أنفاق `wg-quick`، وجدار kill-switch بـ nftables (`inet cloak_killswitch`) | `wg`، `wg-quick`، `nft` |
| الإخفاء (AnonSurf/Tor) | تشغيل/إيقاف AnonSurf، حالة Tor وproxychains، ورفض العمل مع WireGuard | `anonsurf`، `tor`، `proxychains` |
| الهوية (MAC) | سياسة عشوائية العناوين لكل اتصال وتغيير يدوي | `nmcli`، `macchanger` |
| DNS مشفّر | تشغيل dnscrypt-proxy مع نسخة احتياطية من `/etc/resolv.conf` وrollback | `dnscrypt-proxy` |
| المتصفحات + firejail | كشف Firefox / Mullvad / Tor Browser، التحقق من ملفات العزل، ومعاينة أمر التشغيل | `firejail` |
| فحص الانكشاف | تسعة فحوصات موزونة مع درجة كشف 0–100 ومستوى وحكم صريح وتلميحات إصلاح + فحص IP اختياري صريح (`ipinfo.io`) | — |
| المساعد الذكي والتنبيهات | ملاحظات وإجراءات من حالة اللوحة (`/api/advisor`)، جرس في اللوحة وتنبيهات سطح مكتب عبر `notify-send` للحالات الحرجة/المرتفعة | `notify-send` |
| محو الأثر | فحص → خطة → **موافقة بشرية** → تنظيف → دليل قبل/بعد | `journalctl`، `shred`، `fstrim` |
| جلسة بلا أثر | مساحة tmpfs في الذاكرة، معاينة تشغيل المتصفح، ومحو عند الإيقاف | `mount`، `systemd-run` |
| التحقق بعد الجلسة | إعادة فحص البقايا بعد الجلسة أو بعد التنظيف | — |
| الخدمات والتحديثات | قائمة بيضاء لـ `systemctl` وفحص تحديثات قراءة فقط | `systemctl`، `apt` |
| التوافق | بطاقة لكل طبقة (كيف تعمل + الحالة الحيّة + متوافق/يتعارض) ومصفوفة توافق وقسم تعارضات نشطة مع زر إصلاح بعد تأكيد (`/api/compatibility`) | — |
| قرارات معدة مسبقاً | تشغيل نمط جاهز بضغطة واحدة من طبقات متوافقة ومُختبرة (نفق موثوق، إخفاء Tor، تحصين طوارئ، جلسة بلا أثر) مع حالة حيّة وإيقاف المتعارض وتراجع كامل وتدقيق (`/api/presets`) | — |

## المعمار

- **الخلفية** — Python 3.11+ / FastAPI / uvicorn / SQLite (stdlib). تعمل
  بصلاحية root لأنها تدير الجدار وDNS وMAC والـ mount وjournald؛ وكل أمر خارجي
  يُنفَّذ كـ argv بلا shell (`app/exec_safe.py`).
  - عام: `GET /api/health` → `{ok, app, version, time}` و`GET /api/meta`
    (اسم التطبيق، الإصدار، روابط المستودع، عنوان الاستماع).
  - بقية النقاط تتطلب `Authorization: Bearer <token>` أو `X-CP-Token`.
  - التوكن في `/etc/cloak-panel/token` (صلاحية 600، root فقط).
- **الواجهة** — React 18 + TypeScript + Vite 6 + Tailwind v4 + TanStack Query.
  الصفحات: نظرة عامة، WireGuard، الإخفاء، الهوية، DNS، المتصفحات، الانكشاف،
  محو الأثر، الجلسة، الخدمات، التوافق، قرارات معدة مسبقاً، المساعد الذكي، التحديثات، الدليل. العربية افتراضية والإنجليزية
  بمفتاح تبديل (`localStorage.cp_lang`، `localStorage.cp_token`).
- **التخزين** — `/var/lib/cloak-panel/panel.db` (سلسلة تدقيق hash-chained،
  الموافقات، الدليل)، `/var/lib/cloak-panel/evidence/<run_id>/`، مساحات الجلسات
  تحت `/var/lib/cloak-panel/sessions/`، و`updates.json`.
- **ترويسات الأمان** — CSP و`X-Frame-Options: DENY` و`nosniff` و
  `Referrer-Policy: no-referrer` و`Permissions-Policy` على كل استجابة.

## محو الأثر: الموافقة البشرية إلزامية

1. **الفحص** (`GET /api/trace/scan`) يسرد الفئات وحجم البقايا دون أي تغيير.
2. **الخطة** (`POST /api/trace/plan`) صالحة 30 دقيقة.
3. **الموافقة** (`POST /api/trace/approve`) للفئتين المقيّدتين `journal` و
   `system_logs` تتطلب كتابة العبارة الحرفية `CLEAN-SYSTEM-LOGS`. الموافقة
   أحادية الاستخدام، مرتبطة بـ `(run_id, category)`، وتنتهي بعد 15 دقيقة.
4. **التنفيذ** (`POST /api/trace/run`) ينظّف الفئات المختارة فقط. كل جولة تكتب
   `before.json` و`after.json` (المسارات والأحجام وSHA-256) في
   `/var/lib/cloak-panel/evidence/<run_id>/` وتسجّل بصماتهما في `panel.db`.
5. **التحقق** (`GET /api/trace/verify`) يعيد فحص البقايا.

المسارات المحمية التي **لا يمسّها** المحو أبداً تشمل حالة ودليل اللوحتين
(`/var/log/defense-panel`، `/var/lib/defense-panel`، `/var/log/cloak-panel`،
`/var/lib/cloak-panel`، `/opt/cloak-panel`، `/etc/cloak-panel` ونظيراتها للوحة
الرصد). كل إجراء يُضاف إلى سجل التدقيق المتسلسل.

## الضمانات والحدود

- **kill-switch** جدول `inet cloak_killswitch` فقط، ويستثني `lo` وواجهة النفق
  (أول إعداد `/etc/wireguard/*.conf` عند غياب نفق نشط؛ و`iface` اختياري في الطلب)
  وDHCP ونقطة نهاية النفق نفسها (`daddr <ip> udp dport <port>`، تُستخرج من إعداد
  WireGuard) وواجهات/شبكات المختبر (`aitools-lab`، `vboxnet`، `virbr`، `docker`،
  `podman`، `10.90.0.0/24`، `192.168.56.0/24`). يمكن تفعيله بلا نفق نشط
  (fail-closed: تُحجب بقية الحركة الخارجية)، وإنزال النفق **لا** يزيله — يُعطَّل
  يدوياً أو من تدفق الانتقال إلى AnonSurf.
- **الأنماط والقفل المشترك للطبقات:** كل نمط (تطبيق/إيقاف) وكل إجراء طبقة مباشر
  (WireGuard، kill-switch، AnonSurf، DNS المشفّر، الجلسة، الخدمات في القائمة
  البيضاء) يأخذ قفلاً حصرياً واحداً على مستوى العملية، فلا يتداخل نمط مع نقر يدوي
  أبداً؛ والطالب الثاني يستلم `409`. النمط يوقف الطبقات المتعارضة أولاً، ثم يطبّق
  طبقاته بالترتيب، ثم يتحقق من النتيجة، وعند أي فشل يعيد حالة الجهاز السابقة
  (النفق، ربط kill-switch، DNS المشفّر، AnonSurf) — ومع استجابة الفشل تصل قائمتا
  الخطوات والتراجع كاملتين. الأنماط تُطبَّق على **الجهاز بالكامل** وليست للمختبر فقط.
- **تعارض متبادل:** لا يعمل AnonSurf مع WireGuard نشط (والعكس)، ولا يُشغَّل
  AnonSurf مع kill-switch أو DNS المشفّر (dnscrypt-proxy) نشط؛ الخلفية ترفض
  (`409` مع `conflict`/`killswitch`/`dnscrypt`)، والواجهة تعرض تأكيد إيقاف/تعطيل
  ما يتعارض أولاً ثم التشغيل. ولا يُفعَّل DNS المشفّر مع AnonSurf نشط. تبويب
  «التوافق» (`/api/compatibility`) يعرض الحالات والتعارضات النشطة ويقترح الإصلاح
  بعد تأكيد.
- **WireGuard:** لا تُعاد المفاتيح الخاصة أو preshared عبر API. وإذا فشل
  kill-switch بعد `wg-quick up` يُلغى النفق تلقائياً؛ وإذا كان للإعداد endpoint
  وتعذّر تحويله إلى IP يُنزَل النفق بدلاً من تركه محجوباً بصمت خلف kill-switch.
- **المتصفحات** لا تُشغَّل من الـ API إطلاقاً — تعرض اللوحة الأمر فقط.
- **DNS** يحفظ نسخة احتياطية (`/var/lib/cloak-panel/resolv.conf.bak`) قبل تغيير
  `/etc/resolv.conf` ويستعيدها عند الفشل أو التعطيل.
- اللوحة لا تشفّر القرص أو swap، ولا ترقّي الحزم، والقرص غير المشفّر يعني أن
  البيانات «الممحوة» قد تبقى قابلة للاسترجاع. اللوحة تقلّل الآثار وتُنتج دليلاً،
  ولا تعِد بمحوٍ مضمون.

## التنصيب (يحتاج sudo)

```bash
cd frontend && npm install && npm run build && cd ..   # بناء الواجهة مرة واحدة
sudo bash install/install.sh --phase 10                # الأدوات وملفات firejail وproxychains → Tor
sudo bash install/install.sh --phase 70                # الخلفية + venv + توكن API
sudo bash install/install.sh --phase 80                # الواجهة + API على 127.0.0.1:8788 + CLI + أيقونة KDE
sudo bash install/install.sh --phase 85                # فحص التحديثات اليومي (تنبيه فقط)
sudo bash install/install.sh --phase 90                # تحقق قراءة فقط (انظر الملاحظة)
# أو كل المراحل: sudo bash install/install.sh --all
```

- المرحلة 85 تثبّت مؤقّتين: `cloak-panel-updates.timer` (يومياً 09:15) و
  `cloak-panel-notify.timer` (كل 60 ثانية، `python -m app.notify`).
- المرحلة 90 تقرأ الحالة فقط. طلبا POST الوحيدان فيها فحصان مقصودان
  (`/api/trace/run` و`/api/trace/approve` بلا خطة) يجب أن يُرفضا بـ `422` ولا
  يُنشئا شيئاً.
- التوكن: `sudo cat /etc/cloak-panel/token`، ثم افتح `http://127.0.0.1:8788`
  واكتبه مرة واحدة في صفحة الدخول (أو `cloak-panel open`).
- CLI: `cloak-panel open|status|start|stop|restart|logs|update-check|token`.
- كل مرحلة تسجّل ما أضافته في
  `/var/lib/cloak-panel/manifests/<phase>.manifest`.
- إزالة التنصيب: `sudo bash install/uninstall.sh` (يبقي `/var/lib/cloak-panel`؛
  و`PURGE_STATE=1` يحذف التدقيق والدليل أيضاً).

## تنبيه تحديث اللوحة

`GET /api/updates` **يقرأ** فقط الملف المخزّن `/var/lib/cloak-panel/updates.json`.
الفحص الجديد (حزم الأدوات عبر apt وآخر إصدار منشور في GitHub، قراءة فقط عبر
`curl`) يجري من المؤقّت اليومي `cloak-panel-updates.timer` (09:15) أو يدوياً عبر
`POST /api/updates/refresh` (`cloak-panel update-check`). أوقف فحص GitHub بـ
`CP_PANEL_UPDATE_CHECK=0`. الترقية يدوية دائماً: `git pull` ثم المراحل `70` و`80`
و`90`.

## المساعد الذكي وتنبيهات الخطر

- `GET /api/advisor` يبني ملاحظات وإجراءات آمنة بنقرة واحدة من حالة اللوحة
  الحيّة (WireGuard، AnonSurf، kill-switch، DNS، الخدمات، الانكشاف) بشدّات
  `critical`/`high`/`medium`/`info`.
- `cloak-panel-notify.timer` يشغّل `python -m app.notify` كل 60 ثانية. كل ملاحظة
  نشطة من نوع `critical`/`high` تُخزَّن في جدول `notification` (مع تقليم إلى 500
  صف)، وتُسجَّل في سلسلة التدقيق (`notify.danger`)، وتُرسل إلى سطح المكتب عبر
  `notify-send` بمستخدم سطح المكتب (`runuser` بلا shell). التنبيهات تُمنع تكرارها
  لكل حالة بمهلة 6 ساعات (`CP_NOTIFY_COOLDOWN=21600`) وتُصفَّر عند زوال الحالة.
  عطّل تنبيهات سطح المكتب بـ `CP_NOTIFY_DESKTOP=0` في `/etc/cloak-panel/api.env`
  (ويبقى جرس اللوحة يعمل).
- النقاط: `GET /api/notifications` (`{unread, items}`)،
  `POST /api/notifications/{id}/read`، `POST /api/notifications/read-all`.
  الجرس في الترويسة يستعلم كل 15 ثانية ويعرض تنبيهاً منبثقاً للإشعارات الجديدة.

## قرارات معدة مسبقاً

`GET /api/presets` يعيد الأنماط الأربعة الجاهزة مع حالة حيّة
(`active`، `partial`، `ready`، `blocked`). `POST /api/presets/{id}/apply`
(جسم اختياري `{"name": "<wireguard-config>"}`) و`POST /api/presets/{id}/stop`
يعدّلان الطبقات، ومحميان بالتوكن، ومُسجَّلان في التدقيق
(`presets.apply` / `presets.stop`)، ويأخذان القفل المشترك للطبقات. تظهر معاينة
لما سيُوقف/ما سيُشغَّل قبل التأكيد. الأنماط تُطبَّق على **الجهاز بالكامل** —
أوقف الطبقات يدوياً قبل العمل في مختبر.

## التطوير

ابنِ الواجهة مرة قبل `make bundle` / `make verify` (فإن `install/bundle.sh`
والمرحلة 80 يحتاجان `frontend/dist`). وبيئة اختبار الخلفية تحتاج متطلبات
التطوير (`pip install -r requirements-dev.txt`).

```bash
make lint-sh      # bash -n على install/*.sh + py_compile install/patcher.py
make lint-i18n    # بوابة اللغة للواجهة
make test         # pytest للخلفية (وحدات + فحوص ثابتة للتنصيب)
make bundle       # tarball + sha256 في dist/
make verify       # كل ما سبق
```

راجع [CONTRIBUTING.md](CONTRIBUTING.md) و[SECURITY.md](SECURITY.md).
