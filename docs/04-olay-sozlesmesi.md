# Ortak olay sözleşmesi v1

Durum: Faz 1'de şema, doğrulama ve kararlı kodlama uygulandı. Olay üreten giriş/erişim/silme uç noktaları Faz 2–3'te eklendi; `--collector` ile her olay collector'a da iletilir (Faz 4).

Kaynak şema: `contracts/event-v1.schema.json`. Kurulan pakette aynı içeriğin `src/logguard/event-v1.schema.json` kopyası bulunur; test bu iki dosyanın eşitliğini kontrol eder. Değişiklikte ikisi de güncellenir.

| Alan | Tür / anlam |
| --- | --- |
| schema_version | Sabit 1 |
| event_id | UUID; olay kimliği, yeniden denemede değişmez |
| occurred_at | Kaynağın UTC zamanı; YYYY-MM-DDTHH:MM:SS[.kesir]Z; takvim değeri doğrulanır, artık saniye desteklenmez |
| source_id | Şimdilik `web-lab` |
| request_id | UUID; aynı HTTP isteğindeki olayları ilişkilendirir |
| actor_id | Sentetik kullanıcı kimliği veya kimlik bilinmiyorsa null |
| event_type | Şemada tanımlanan yedi olay türünden biri |
| resource | İşlem hedefi; ham URL/sorgu veya sır içermez |
| outcome | SUCCESS, DENIED, FAILURE veya REQUESTED |

Ek alanlar reddedilir. Şema biçimi kontrol eder; event_type/outcome iş kuralları olay üreticilerinin Faz 2 testlerinde doğrulanacak. Tüm string alanları JSON serileştiriciyle kodlanır; elle birleştirilmiş JSON veya HMAC mesajı üretilmez. Kaynak zamanı mutlak doğru kabul edilmez; collector ayrı kabul zamanı tutar.

Parola, çerez, oturum anahtarı, erişim token'ı, HMAC anahtarı ve kişisel veriler olay alanlarına yazılmaz. Ek alanları reddetmek, izin verilen alanlara yanlışlıkla sır konmasını tek başına önlemez; üretici kodu ayrıca incelenir.

`examples/source-event.json` test verisidir. Silme işlevinin hedefi `resource=audit:<id>` gibi sentetik bir referansla belirtilir. Toplayıcı sıra numarası/zincir etiketi bu kaynak sözleşmesinin parçası değildir; [mimari kararlar](03-mimari-kararlar.md) ayrı zarfı tanımlar.

Sözleşme değişikliği: önce belge ve iki şema kopyası, sonra test örneği, üretici ve tüketici güncellenir. Uyumsuz değişiklikte schema_version artırılır; diğer ekip üyesine devir notu bırakılır.
