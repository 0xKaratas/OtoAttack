# OtoAttack 2.0.0

Göz amblemli terminal menüsü, güvenli HTTP/TLS yapılandırma denetimi, raporlama ve SQLite oturum hafızası.

## Gereksinimler
- Python 3.10+
- Harici Python paketi gerekmez.

## Kullanım
```bash
python3 otoattack.py --menu
python3 otoattack.py https://example.test --rate 1 --max-requests 30
python3 -m unittest discover -s tests -v
```

Yalnızca sahip olduğunuz veya açıkça test izniniz bulunan sistemlerde kullanın.

## Dahil olanlar
- TLS sertifika doğrulaması zorunlu; doğrulamayı atlayan fallback yok.
- Thread-safe CookieJar ve ortak istek hız sınırlayıcı.
- DNS / timeout / TLS / bağlantı hatalarını ayrı sınıflandırma.
- HTTP güvenlik başlığı denetimi.
- JSON ve Markdown raporları.
- SQLite kalıcı oturum hafızası.
- Göz amblemli Türkçe terminal menüsü.

## Kapsam
Bu sürüm, paylaşılan eski betikteki parola deneme, exploit payload'ları,
SQLMap ile tırmandırma, geniş port taraması ve otomatik zafiyet istismarı
modüllerini içermez. Bunlar yerine düşük etkili yapılandırma denetimleri sunar.
