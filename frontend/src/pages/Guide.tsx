import { useState } from 'react'
import { BookOpen } from 'lucide-react'
import { Panel } from '../components/Cards'
import { useT } from '../i18n'

const CHAPTERS: { title: string; body: string }[] = [
  { title: 'الطبقات وكيف تترابط', body: 'اختر طبقة واحدة للإخفاء في كل مرة: WireGuard للـ VPN، أو AnonSurf/Tor. لا تشغّلهما معاً. الـ kill-switch يحمي نفق WireGuard، و DNS المشفّر يحمي الاستعلامات، وعشوائية MAC تخفي هوية الجهاز على الشبكة المحلية، والمتصفحات داخل firejail تعزل الشبكة عن التطبيق.' },
  { title: 'kill-switch لا يترك ثغرات', body: 'يضيف جدولاً باسم inet cloak_killswitch بسياسة output drop ويسمح فقط بـ loopback ونفق WireGuard و DHCP والشبكات المحلية والمختبر (aitools-lab, vboxnet, virbr, docker, podman). لا يمسّ أي جدول nftables آخر. عند تعطيله تُحذف الجداول ويعود الاتصال الطبيعي.' },
  { title: 'درجة «هل تم كشفي؟»', body: 'تسع فحوصات موزونة: طبقة الإخفاء (25)، DNS (15)، المسار الافتراضي (15)، IPv6 (10)، عشوائية MAC (15)، kill-switch (10)، تشفير swap (5)، تشفير القرص (5)، firejail (5). الفحص الخارجي اختياري ويرسل طلباً إلى ipinfo.io فقط عند الضغط.' },
  { title: 'محو الأثر يتطلب موافقة بشرية', body: 'سجلات النظام و journald لا تُمحى إلا بعد إصدار خطة (صالحة 30 دقيقة) ثم كتابة العبارة الحرفية CLEAN-SYSTEM-LOGS لكل جولة وفئة. كل جولة تحفظ لقطة قبل/بعد مع SHA-256 في /var/lib/cloak-panel/evidence كدليل على الاختبار. أدلة لوحة الرصد وبيانات اللوحتين محمية دائماً.' },
  { title: 'جلسة بلا أثر', body: 'تبدأ الجلسة مساحة tmpfs في الذاكرة (افتراضي 512MB) وتعرض أمر تشغيل المتصفح داخل firejail مع ملف شخصي خاص. عند الإيقاف تُفصل المساحة وتُمحى، ويمكن إعادة ضبط swap وتقليم القرص، ثم يُعاد التحقق من البقايا. الجلسة لا تمسح بقية آثار النظام.' },
  { title: 'حدود يجب معرفتها', body: 'اللوحة لا تشغّل المتصفحات من الواجهة (تعرض الأمر فقط)، ولا تشفّر القرص أو swap تلقائياً، ولا تنفّذ أي ترقية. الـ DNS المشفّر لا يعمل مع AnonSurf. إن كان القرص غير مشفّر فالمحو لا يجعل البيانات غير قابلة للاسترجاع بشكل مضمون — «محو الأثر» يقلّل الآثار ويكتب دليلاً، لا يعِد ببطاقة بيضاء.' },
]

export function GuidePage() {
  const { t } = useT()
  const [active, setActive] = useState(0)

  return (
    <div className="grid gap-4 lg:grid-cols-[260px_1fr]">
      <Panel title={t('فصول الدليل')} hint={t('شرح مبسّط لكل وحدة وحدود ما تفعله')}>
        <nav className="space-y-1">
          {CHAPTERS.map((c, i) => (
            <button
              key={c.title}
              onClick={() => setActive(i)}
              className={`flex w-full items-start gap-2 rounded-xl px-3 py-2.5 text-start text-sm transition ${
                active === i
                  ? 'bg-lime-500/10 font-semibold text-lime-200 ring-1 ring-lime-500/30'
                  : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
              }`}
            >
              <BookOpen className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{t(c.title)}</span>
            </button>
          ))}
        </nav>
      </Panel>

      <Panel>
        <article>
          <h2 className="mb-3 border-b border-slate-800 pb-3 text-xl font-black text-slate-100">{t(CHAPTERS[active].title)}</h2>
          <p className="text-sm leading-8 text-slate-300">{t(CHAPTERS[active].body)}</p>
        </article>
      </Panel>
    </div>
  )
}
