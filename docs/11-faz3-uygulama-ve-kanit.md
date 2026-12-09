# Faz 3: güvenli işlev ve sistem koruması

Durum: **güvenli sürüm, ret kaydı ve erişim-ayrımının dosya-sistemi katmanı ölçüldü**. Tarih: 6 Aralık 2026. HMAC zinciri, collector ve checkpoint (Faz 4) hâlâ yoktur; genel tespit oranı iddiası yoktur.

## 1. Düzeltilen zafiyetin kesin tanımı

Faz 2'de gösterilen zafiyet: kimliği doğrulanmış sıradan kullanıcı, kayıt yönetimi işlevinde **sunucu tarafı işlem yetkilendirmesi eksik** olduğu için denetim kaydını silebiliyordu (CWE-862). Faz 3 bu işlevi aynı uç nokta üzerinde düzeltir; zafiyetli sürüm karşılaştırma için ayrı modda korunur.

Üç mod ayrı veritabanı ve ayrı çerez kullanır; birinin durumu diğerini etkilemez:

| Mod | Silme isteği | Amaç |
| --- | --- | --- |
| `baseline` | 403; deney kapalı (yalnızca mod geçişi) | Varsayılan; nötr temel |
| `vulnerable` | 200; kayıt silinir (kasıtlı CWE-862) | Zafiyet gösterimi (Faz 2 / E01) |
| `secure` | 403; reddedilir ve `AUDIT_DELETE_DENIED` yazılır | Düzeltme (Faz 3 / E02) |

## 2. Kod düzeltmesi (diff özü)

Dosya: [web.py](../src/logguard/web.py), `delete_audit_log` ve yeni `audit_deletion_authorized`.

Yetki kararı açık bir fonksiyona taşındı; güvenli modda her silme isteği bu **yetkilendirme kontrolünden** geçer. Zafiyetli mod, karşılaştırma için bu kontrolü kasıtlı olarak atlar. Denetim kayıtları her uygulama rolü için salt-ekleme kabul edilir: normal kullanıcı reddedilir, salt-okunur denetçi de reddedilir.

```python
def audit_deletion_authorized(user):
    # Audit kayıtları her rol için salt-ekleme; web üzerinden hiçbir rol silemez.
    return False

# delete_audit_log içinde, güvenli modda:
if mode == "secure":
    if not audit_deletion_authorized(g.user):
        event = record_event("AUDIT_DELETE_DENIED", f"audit:{log_id}", "DENIED", actor_id=g.user["id"])
        return jsonify(error="audit_delete_denied", event_id=event["event_id"], mode="secure"), 403
```

Kontrol, kayıt aranmadan **önce** çalışır; yetkisiz çağıran, kaydın var olup olmadığını öğrenemez (varlık sızıntısı yok). Var olmayan `log_id` de 403 + ret kaydı alır, 404 almaz. SQLite aralığını aşan ID'lerde ret kaydının hedefi `audit:out-of-range` olarak yazılır (9 Aralık düzeltmesi: önceden 123+ haneli ID şemadaki 128 karakter sınırını aşıp 500 hatası veriyordu). `AUTH_CHECK → DENY → LOG` sırası korunur. CSRF ve oturum kontrolleri önkoşul olarak kalır; deneydeki fark yalnızca işlem yetkilendirmesidir [S2–S3].

## 3. Ölçülen E02: aynı istek, güvenli sürüm

Komut (proje sanal ortamında):

```bash
.venv/bin/python scripts/run_phase3_e02.py
```

Betik kendi geçici portlu loopback sunucusunu ve yeni, sentetik instance verisini kullanır; harici hedef veya veritabanı kabul etmez. E01 ile **aynı** HTTP isteğini güvenli moda gönderir. Kaynak fingerprint'i ve ölçüm zamanı [result.json](../evidence/phase3-e02/result.json) içindedir.

| Sınır | Ölçülen sonuç | Kanıt |
| --- | --- | --- |
| Test kullanıcısı girişi | HTTP 200; rol user | result.json |
| Korunan rapor isteği | HTTP 403; ACCESS_DENIED event_id | before.json |
| Silme öncesi hedef | API'de var; SQLite'ta 1 kayıt | before.json + DB sayımı |
| Aynı user ile silme | **HTTP 403; `audit_delete_denied`** | result.json |
| Silme sonrası hedef | API'de var; SQLite'ta **1 kayıt** (korundu) | after.json + DB sayımı |
| Üretilen iz | `AUDIT_DELETE_DENIED` var; `AUDIT_DELETE_SUCCEEDED` **yok** | after.json |
| Görünür toplam | 2 → 3 | Ret olayı eklendi, hedef korundu |
| Çıkış sonrası audit erişimi | HTTP 401 | result.json |

E01 ↔ E02 karşılaştırması: aynı aktör, aynı istek; zafiyetli sürümde hedef iz bırakmadan kaybolur (silme loglanmaz, 9 Aralık güncellemesi), güvenli sürümde hedef korunur ve `AUDIT_DELETE_DENIED` yazılır. Bu, önleme (prevention) kanıtıdır; web katmanıyla sınırlıdır.

## 4. Denetçi rolü

Arayüz (9 Aralık): güvenli modda da kayıt satırlarında aynı "Test kaydını sil" düğmesi görünür ve güvensiz moddaki isteğin aynısını gönderir; sunucu 403 ve "yetkiniz yok, ret kaydedildi" mesajıyla reddeder. Böylece tarayıcı demosunda iki mod aynı işlemle karşılaştırılır; düğmeyi gizlemek yetkilendirme sayılmaz, kontrol sunucudadır. Test: `test_secure_audit_page_offers_the_same_delete_button_and_server_refuses`.

Denetçi (`lab_auditor`) tüm sentetik olayları okur ama silemez; güvenli modda silme isteği aynı şekilde 403 + ret kaydı alır. Test: [test_secure.py](../tests/test_secure.py), `test_secure_auditor_is_also_denied_deletion`.

## 5. Erişim ayrımı — dosya-sistemi katmanı (E10-light)

ADR-002 güven alanının **ilk somut katmanı** ölçüldü. İddia abartılmaz: bu bir dosya-sistemi izin kanıtıdır, tam OS-hesabı ayrımı değildir.

Komut:

```bash
.venv/bin/python scripts/run_phase3_e10.py
```

Betik `runtime/` altında tek kullanımlık bir collector deposu kurar, collector'a ait bir kaydı yazar, depoyu salt-okunur kilitler ve **web kimliğiyle** yazmayı dener; sonra depoyu siler. [result.json](../evidence/phase3-e10/result.json).

| Kontrol | Ölçülen sonuç |
| --- | --- |
| Web config'de collector/HMAC/chain anahtarı | Yok (offender listesi boş) |
| Var olan collector kaydına ekleme (web kimliği) | Reddedildi — `EACCES` |
| Kilitli depoda yeni dosya oluşturma (web kimliği) | Reddedildi — `EACCES` |

Sınırlar: tek kullanıcılı makinede dosya izinleri kullanıldı; ayrı OS hesabı/konteyner değil. Depo sahibi (veya root) hâlâ değiştirebilir; betik normal kullanıcı altında çalışır ve root/non-POSIX durumunu `INCONCLUSIVE` olarak raporlar. Tam OS-hesabı ayrımı, checkpoint yazıcısı ayrımı ve HMAC zinciri Faz 4'te tamamlanacak. ADR-002 gereği "ayrı güven alanı tamamen uygulandı" yazılmaz; yalnızca dosya-sistemi katmanı kanıtlandı.

Güven-alanı iskeleti ve Faz 4 sınırı: [collector/README.md](../collector/README.md).

## 6. Testler

Komut ve sonuç:

```
.venv/bin/python -m pytest
58 passed
```

Yeni testler [test_secure.py](../tests/test_secure.py): kullanıcı reddi + kayıt korunur + ret kaydı; denetçi reddi; varlık sızıntısı yok; CSRF önkoşulu; oturum zorunluğu; güvenli sağlık ucu (phase 3); üç modun ayrı veritabanı; web config'de collector anahtarı yok; bilinmeyen mod reddi. Faz 2 davranışı (vulnerable) değişmedi; `baseline` hâlâ silme açmaz.

## 7. İster matrisi etkisi

- **R04** (düzeltilmiş kod, ret cevabı, ret kaydı): kod diff'i + E02 ile karşılandı.
- **R05** (sistem seviyesi önlem): dosya-sistemi izin katmanı ölçüldü (E10-light); tam ayrım Faz 4.
- **R06** (güvensiz → güvenli aynı işlem): E01/E02 karşılaştırması kuruldu; nihai tablo Faz 5.

## 8. Faz 4 devri (sıradaki iş — arkadaşın)

- Collector: v1 kaynak olayını doğrula, tek yazıcıyla sırala, `seq/received_at/chain_id/key_id/prev_tag/tag` ata (ADR-003/004). Web'e zincir anahtarını verme.
- Checkpoint servisi ve doğrulayıcı (ADR-005); E04–E09 bütünlük deneyleri.
- OS-hesabı/konteyner ayrımını E10'un dosya-sistemi katmanının üstüne koy.
- Entegrasyon: web `record_event` çıktısını collector'a kimliği doğrulanmış yerel alımla bağla. (Sonradan A üstlendi; 9 Aralık'ta tamamlandı, [docs/12 bölüm 8](12-faz4-uygulama-ve-kanit.md).)
