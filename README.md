<p align="center">
  <img src="assets/logo-emerald.png" width="220" alt="قَيد — Qayd" />
</p>

# قَيد — Qayd

<p align="center">
  <strong>نظام حماية وتركيز مفتوح المصدر لنظام ويندوز — بواجهة زجاجية ناعمة (Liquid Glass) وشريك أمان بسيط</strong><br/>
  Open-source Windows content blocker & focus guardian with an Apple-inspired Liquid Glass UI and multi-layer tamper protection.
</p>

---

## أبرز المميزات (Features)
- **واجهة زجاجية متحركة ناعمة (Apple Frosted Light & Midnight Dark):** تصميم عربي RTL مريح بدون مصطلحات تقنية معقدة، مبني على `WebView2` وCSS/SVG `Liquid Glass` مع حركات ناعمة.
- **حماية شاملة ضد المحتوى الضار:** خادم DNS محلي (`127.0.0.1:53`)، فرض البحث الآمن في Google وBing وDuckDuckGo، وضع التقييد في YouTube، وحجب `DNS-over-HTTPS`.
- **حظر الكلمات المفتاحية مع استثناءات ذكية:** تُحظر الكلمات في **كل مكان افتراضياً**، مع إمكانية استثناء موقع موثوق (مثل موقع تعليمي) أو برنامج معين (مثل محرر كود) من كلمة محددة أو جميع الكلمات.
- **حماية إضافة المتصفح من الإزالة:** حظر صفحة `chrome://extensions` و`edge://extensions` عبر سياسات المتصفح، منع التصفح الخفي/الضيف، ومراقب نبض الإضافة الذي يغلق المتصفح تلقائياً عند تعطيل الإضافة أو حذفها.
- **حظر المتصفحات غير المدعومة + وضع التركيز اليومي (`Focus Mode`).**
- **حماية قوية من الحذف والتعطيل:** خدمتان بصلاحية `NT AUTHORITY\SYSTEM` (`Watchdog` مزدوج)، قفل `Service DACL`، تسجيل في `SafeBoot` (الوضع الآمن)، قفل `NTFS ACLs`، وحارس أوامر ذكي.
- **شريك أمان سهل لغير التقنيين (3 خيارات):**
  1. **الموافقة بالبريد الإلكتروني (الافتراضي):** أزرار جاهزة لـ `Gmail` و`Outlook` و`Yahoo` بدون إدخال خادم أو منفذ، مع إرسال رمز موافقة `HMAC-SHA256` فوري لشريكك.
  2. **رمز شريك الأمان السري:** بدون بريد أو إنترنت — الشريك يضع رمزاً لا تعرفه أنت.
  3. **مؤقت التهدئة (`Time Delay`):** انتظار ساعة / 6 ساعات / 24 ساعة / 3 أيام قبل أي تعطيل أو حذف.

---

## الأمان والخصوصية
- جميع البيانات وقوائم الحظر وكلمات المرور تبقى **محلياً على جهازك فقط** (كلمات مرور البريد مشفرة عبر Windows `DPAPI`).
- لا يتصل البرنامج بأي خادم خارجي ولا يحتوي على أي مفاتيح API مدمجة أو أدوات تتبع.
- إضافة المتصفح وواجهة البرنامج خالية من أي سكربتات CDN خارجية وتعمل Offline بالكامل.

---

## البناء من المصدر (Build from Source)

المتطلبات:
- Windows 10/11
- `.NET 10 SDK`
- `MinGW-w64 (UCRT / g++)` (مثل `BrechtSanders.WinLibs.POSIX.UCRT`)
- Microsoft Edge WebView2 Runtime (مثبّت تلقائياً في ويندوز 10/11)

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

ينتج مجلد `dist\` الجاهز للتثبيت والتوزيع:
- `Install-Qayd.bat` — تثبيت كامل وتفعيل خدمات `SYSTEM` (بصلاحية المسؤول).
- `Update-Qayd.bat` — تحديث الواجهة والملفات لتثبيت سابق دون فقد الإعدادات.
- `Uninstall-Qayd.bat` — إزالة كاملة (لا يعمل إلا بعد موافقة شريك الأمان من داخل الواجهة).

---

## الهيكلة (Architecture)
- `native/service/` — خدمة النظام الرئيسية (`SYSTEM`) + خادم DNS + IPC + SMTP TLS.
- `native/watchdog/` — خدمة الحارس المزدوج (`Watchdog`).
- `native/agent/` — مراقب النظام والكلمات (`Windows UI Automation`) + Focus Mode.
- `extension/` — إضافة Chrome/Edge (`Manifest V3`) مع نبض مراقبة (`Heartbeat`).
- `ui/` — قشرة `.NET 10 WPF` + `WebView2` + واجهة `wwwroot/` بنظام `Liquid Glass`.
- `installer/` — سكربتات التثبيت والتحديث والإزالة المحمية.

---

## الرخصة (License)
هذا المشروع منشور تحت رخصة [MIT](LICENSE) — متاح للاستخدام والتطوير والمشاركة للجميع.
