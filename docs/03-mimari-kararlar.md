# Mimari kararlar (Faz 3–4'te uygulandı; ölçümler docs/11 ve docs/12'de)

## ADR-001: Küçük yerel laboratuvar

Python 3.11+, Flask, uygulama için SQLite, collector için JSON Lines seçildi. Büyük mesajlaşma veya SIEM sistemi yok. Web sunucusu varsayılan olarak loopback'e bağlıdır. Faz 1 yalnızca başlangıç/health uç noktalarını içerir; tasarım şeması çalışan mimari değildir.

```mermaid
flowchart LR
    U[Test kullanıcısı] --> W[Web uygulaması]
    W --> DB[SQLite: iş ve demo audit verisi]
    W --> C[Kimliği doğrulanan olay alımı]
    C --> L[Collector'a ait zincir deposu]
    C --> Q[Ayrı checkpoint hizmeti / hesabı]
    L --> V[Doğrulayıcı]
    Q --> V
    V --> R[Terminal uyarıları / deney raporu]
```

## ADR-002: Güven alanları

Web uygulaması collector deposuna ve HMAC anahtarına erişmez. Collector kaynak kimliğini ayrı bir aktarım kimliğiyle doğrular. Kaynak kimliği HMAC zincir anahtarı değildir. Sadece farklı modül veya süreç olması OS erişim ayrımı sağlamaz.

Faz 3'te uygulanacak en az ayrıcalık kanıtı: web süreci kimliği collector deposunu okuyamamalı/değiştirememeli; collector depo anahtarı web yapılandırmasında bulunmamalı; checkpoint deposunu log dosyasına yazabilen deney aktörü değiştirememeli. OS hesabı veya ayrı kullanıcı ve ayrı bağlamalarla konteyner seçimi ortam uygunluğuna göre yapılacak. Bu kanıt alınmadan "ayrı güven alanı uygulandı" yazılmayacak.

Kaynak deposunu ele geçiren bir aktör, sonradan collector'a ulaşmış kopyayı silemez. Collector'a ulaşmadan kaybolan ya da yanlış üretilen olaylar bu güvenceye dahil değildir.

## ADR-003: Tek yazıcı ve collector tarafından atanan sıra

Web yalnızca v1 kaynak olayını gönderir. Collector doğrular, tek yazıcıyla sıralar, `seq`, `received_at`, `chain_id`, `key_id`, `prev_tag` ve `tag` alanlarını atar. Uygulamanın gönderdiği `seq`/`tag` reddedilir. `event_id` için idempotent alım: aynı kimlik ve aynı içerik tekrar gelirse yeni satır yazmadan önceki alındı cevabı döner; aynı kimlik farklı içerikle gelirse çatışma uyarısı oluşur. Tekrar gönderim her zaman saldırı sayılmaz.

## ADR-004: Zincir biçimi

Tasarlanan zarf: `{chain_id, key_id, seq, received_at, event, prev_tag, tag}`. Zincir başlangıcında `seq=1`, `prev_tag` 64 adet sıfırdır; zincir kimliği her yeni zincirde farklıdır. HMAC-SHA256, `tag` hariç tüm zarfın kararlı JSON baytları üzerinde hesaplanır. `prev_tag` önceki kaydın HMAC etiketidir; belirsiz `prev_hash` veya gereksiz `payload_hash` alanı kullanılmaz. Doğrulama sabit süreli karşılaştırma kullanır [S8].

Kodlama: UTF-8; sıralı anahtarlar; boşluksuz ayırıcılar; NaN yok; yalnızca şemada tanımlı türler; serbest kayan noktalı metadata yok. Kaynak olay kodlayıcısı Faz 1'de, zarf şeması ve imzalayıcı Faz 4'te eklendi. Bu yöntem genel RFC 8785 uyumluluğu iddia etmez. Dosya satırı sonunda tek `LF` kayıt ayırıcısıdır; HMAC'in parçası değildir.

Anahtar collector güven alanındadır. Bir sır dosyası veya ortam değişkeni collector ele geçirilmesine karşı koruma sağlamaz. HMAC'i hesaplayan süreç anahtarı kullanabilir; harici imzalama/HSM bu projenin çekirdeğinde yok. Anahtar ve checkpoint sahibi ele geçirilirse yeniden yazılmış geçerli zincir ihtimali açıkça raporlanır.

## ADR-005: Checkpoint ve son kayıt kaybı

Checkpoint `{chain_id, seq, tag}` içerir; log deposundan ayrı korunan, en son güvenilir referanstır. Doğrulayıcı checkpoint'in işaret ettiği sıranın varlığını ve etiket eşleşmesini denetler. `log_last_seq < checkpoint_seq` eksikliktir. `log_last_seq > checkpoint_seq` tek başına saldırı değildir; henüz referansa bağlanmamış kuyruk olabilir.

Çekirdek deneyde her kabul edilen kayıt için: log dayanıklı yazılır, checkpoint güncellenir, sonra alındı cevabı verilir. Dosyalar arası atomiklik varsayılmaz. Yeniden başlatmada uyuşmazlık ve yarım JSON satırı sessizce düzeltilmez; inceleme gerektiren durum olarak durdurulur. İdempotent yeniden deneme için geri kazanım senaryosu Faz 4'te tanımlanır. Periyodik checkpoint'e geçilirse son checkpoint sonrası kör aralık mutlaka açıklanır.

Eski log ve eski checkpoint birlikte geri alınabiliyorsa rollback tespiti garanti edilemez. Kontrol noktasının ayrı klasörde olması tek başına yeterli erişim ayrımı değildir.

Uygulama (9 Aralık): collector CLI zinciri `--store`, checkpoint'i `<store>.checkpoint`, anahtarı `<store>.key` klasörüne yazar. Bu laboratuvarda üçü aynı OS hesabındadır; dağıtımda checkpoint ayrı hesap/disk veya salt-ekleme ortamında, anahtar yalnızca collector hesabında tutulmalıdır. E12 bu ayrımın neden gerektiğini ölçer: checkpoint zincirle aynı yerde ve yazılabilirse son kaydın silinmesi fark edilmez.

## ADR-006: Engelleme, tespit ve saklama

Güvenli sürümde normal kullanıcı audit silme isteği 403 alır. Denetçi okuma rolüdür. Geçmiş collector kaydı web uygulamasından fiziksel silinmez. Saklama/arşivleme sistem yöneticisinin ayrı bakım politikasıdır; 365 gün veya mevzuat zorunluluğu uydurulmaz. Tam retention/tombstone sistemi çekirdek kapsamda yoktur.

HMAC uyuşmazlığı, sıra boşluğu, prev_tag uyuşmazlığı ve checkpoint uyumsuzluğu açıklanabilir temel anomali sınıflarıdır. Her uyarı etkilenen kayıt aralığını ve sebebini söyler; otomatik "kesin saldırgan" hükmü vermez. Gelişmiş web paneli isteğe bağlıdır.

## ADR-007: Teslimat garantisi

Çekirdek: kimliği doğrulanan yerel alım, şema kontrolü, alındı cevabı ve görünür hata. Dayanıklı outbox/kuyruk henüz kapsamda değildir; sıfır kayıp veya exactly-once teslim iddiası yok. İstemcinin alındı cevabını kaybetmesi tekrar gönderime yol açabilir. Uygulama ele geçirildiğinde kaynağın doğruyu söylemesi kanıtlanamaz. HMAC burada depolama bütünlüğü içindir; aktarım kimlik doğrulamasının yerine geçmez.

Kaynak temeli: [S3, S4, S8](07-kaynakca.md). HMAC zinciri ve checkpoint protokolü LogGuard tasarım önerisidir; OWASP'ın birebir dayattığı mimari olarak sunulmaz.
