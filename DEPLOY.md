# نشر الموقع على Netlify من GitHub

الموقع يحتاج Netlify Functions و Netlify Blobs. لا تنشر بالسحب (drag and drop) لأن الدوال لا تعمل.

## 1. اربط المشروع بـ GitHub

في Freebuff: النقاط الثلاث ⋮ في سطر المشروع ← **Connect to GitHub…** ← وافق.
تأكد أن المستودع يحتوي هذه الملفات:

- `index.html`, `styles.css`, `script.js`, `gallery.json`
- `assets/images/`
- `netlify.toml`
- `build-netlify.mjs`
- `package.json`, `package-lock.json`
- `netlify/functions/api.mjs`

مجلدا `public/` و`node_modules/` غير مرفوعين، وهذا صحيح: Netlify يبنيهما.

## 2. استورد المستودع في Netlify

1. افتح `https://app.netlify.com/start`.
2. اختر **Import from GitHub**.
3. اختر المستودع.
4. اترك الإعدادات كما هي. `netlify.toml` يضبط:
   - أمر البناء: `npm run netlify:build`
   - مجلد النشر: `public`
   - مجلد الدوال: `netlify/functions`
5. اضغط **Deploy**.

## 3. أضف كلمة سر المالك

1. في Netlify: **Site configuration** ← **Environment variables**.
2. اضغط **Add a variable**.
3. الاسم: `AFAQ_OWNER_PASSWORD`
4. القيمة: كلمة سر قوية، 8 أحرف أو أكثر.
5. احفظ، ثم **Deploys** ← **Trigger deploy** ← **Deploy site**.
6. اختياري: لتشغيل مساعد الكتابة بالذكاء الاصطناعي أضف متغيراً اسمه `ROUTERPLUS_API_KEY` بقيمة المفتاح من `https://app.routerplus.com/console/keys`. أضف رصيداً 25 دولاراً على الأقل من `https://app.routerplus.com/console/billing` قبل أول استخدام. المفتاح يبقى في Netlify فقط، ولا يوضع في المستودع.

بدون هذا المتغير الموقع يُقرأ فقط، ولا يمكن التعديل.

## 4. بعد النشر

1. رابط الزوار: `https://afaq-dz.netlify.app/`
2. رابط المالك: `https://afaq-dz.netlify.app/owner` — يطلب كلمة السر ويفتح التعديل.
3. أدخل `AFAQ_OWNER_PASSWORD`.
4. عدّل الأسعار وارفع الصور. يحفظها Netlify Blobs، ويراها كل زائر.

## ملاحظات

- الأسعار والصور تُحفظ في Netlify Blobs، لا في المتصفح.
- لتغيير كلمة السر: غيّر قيمة `AFAQ_OWNER_PASSWORD` في Netlify ثم أعد النشر.
- لا تضع أي مفتاح في المستودع. الأسرار في Netlify فقط.
