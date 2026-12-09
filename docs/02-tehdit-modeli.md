# Tehdit modeli ve saldırı akışı

## Web bağlantısı ve ATT&CK gerekçesi

Bu laboratuvarda saldırgan, web uygulamasında sıradan test hesabıyla oturum açmış aktördür. Uygulamanın kendi denetim kaydını yöneten HTTP işlevi oturumu kontrol eder ancak silme işlemine ilişkin yetkiyi kontrol etmez (CWE-862). Aktör, önceden üretilmiş erişim reddi kaydını audit görünümünden kaldırır. T1070 eşleştirmesi, kaydın incelenebilirliğini azaltma amacına dayanır; yetkilendirme açığı ile ATT&CK davranışı farklı kavramlardır [S1, S2].

Güncel MITRE sayfası log girdilerinin seçilerek silinmesini/değiştirilmesini anlatır. Sayfadaki taktik **Stealth**, T1070 nesne sürümü **3.0**, son değişiklik **12 Mayıs 2026**; erişim **2 Aralık 2026**. Ders PDF'si Stealth (Defense Evasion) ifadesini kullanır. Güncel ve tarihsel terminoloji açıklanır. ATT&CK yayın sürümü ile teknik nesnesinin sürümü karıştırılmaz. Veritabanı satırı silmek doğrudan bir dosya silme gösterimi olmadığından T1070.004 zorlanmaz; alt teknik iddiası yoktur.

## Varlıklar ve aktörler

| Varlık / aktör | Yetki veya korunacak özellik |
| --- | --- |
| user | Giriş, korunan sayfaya erişim denemesi; audit silme yetkisi yok |
| auditor | Kayıt okuma; fiziksel audit silme yetkisi yok |
| Web süreci | İş verisi ve güvensiz demo deposu; collector deposuna dosya erişimi yok |
| Collector | Kaynak doğrulama, şema kontrolü, sıralama, HMAC üretme ve kayıt |
| Doğrulayıcı / checkpoint sahibi | Log deposundan ayrı güvenilir referansı koruma |
| Laboratuvar operatörü | Sadece belirlenmiş deney kopyalarını değiştirme; gerçek sistemlere dokunmama |

## Saldırgan yetkileri ve sınır

İlk deneyde saldırganın yalnızca kendi test oturumu ve uygulama HTTP erişimi vardır; OS yöneticisi veya collector anahtarına sahip değildir. Başlangıçta ayrı bir yetki yükseltme/sızma açığı varsayılmaz. Korunan kaynağa erişim reddi gibi sentetik bir faaliyet üretir, sonra izini audit deposundan siler.

Sonraki bütünlük deneyinde operatöre açıkça adlandırılmış test deposu kopyasına yazma yetkisi verilir; HMAC anahtarı ve checkpoint erişimi verilmez. Bu ikinci deney ilk web saldırısının devamında elde edilmiş bir yetki gibi gösterilmez.

Tüm bileşenlere yönetici erişimi, collector'ın kötü niyetli davranması, kabul edilmeden önce hiç üretilmeyen olaylar ve uygulamanın doğru olay söylediğinin kanıtı koruma iddiamızın dışında. HMAC değişmezlik, olay doğruluğu veya inkâr edilemezlik garantisi değildir.

## Güvensiz saldırı akışı (Faz 2'de uygulandı)

```mermaid
sequenceDiagram
    actor U as Test kullanıcısı
    participant W as Güvensiz web uygulaması
    participant D as Yerel audit deposu
    actor A as Denetçi
    U->>W: Kendi hesabıyla giriş
    U->>W: Korunan kaynağa erişim denemesi
    W->>D: ACCESS_DENIED, bilinen event_id
    Note over W,D: Operatör önce durumunu kanıt olarak alır
    U->>W: Aynı audit kaydı için silme isteği
    Note over W: Oturum var; işlem yetkisi kontrolü yok (CWE-862)<br/>silme işlemi loglanmaz (CWE-778)
    W->>D: Seçilen sentetik kaydı sil
    W-->>U: İşlem sonucu
    A->>W: Denetim kayıtlarını incele
    W-->>A: Yalnızca normal giriş/çıkış; hedef ve silme izi yok
```

"Gizli kaldı" ifadesi uygulama audit deposu ve denetçinin görünümü için geçerlidir; E01'de ölçüldü ([docs/10](10-faz2-uygulama-ve-kanit.md)). Uygulamanın dışındaki web sunucusu erişim günlüğü DELETE isteğini kaydeder; yedekler veya adli kalıntılar da kalabilir. Tam görünmezlik iddia edilmez.

## Güvenli işlem ve bağımsız tespit

```mermaid
flowchart TD
    A[Normal test kullanıcısının aynı isteği] --> B[Sunucuda işlem yetkisi kontrolü]
    B --> C[403: silme engellenir]
    C --> D[AUDIT_DELETE_DENIED collector'a iletilir]
    D --> E[Kayıt ve zincir deposu]
    F[Operatörün deney kopyasına müdahalesi] --> G[Doğrulayıcı: HMAC, sıra, zincir ve checkpoint]
    G --> H[Bozulma veya eksiklik uyarısı]
```

Bu akış Faz 3–4'te uygulandı ve ölçüldü: ret E02, collector'a iletim ve karşılaştırma E11, zincir müdahaleleri E04–E07 ([docs/11](11-faz3-uygulama-ve-kanit.md), [docs/12](12-faz4-uygulama-ve-kanit.md)).

Kaynaklar: [S1–S5](07-kaynakca.md).
