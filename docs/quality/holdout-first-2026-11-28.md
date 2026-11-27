# Замер качества анализатора

Правила 2026.11.7 · анализатор 0.3.1 · файлов: 19

Синтетические сценарии проверяют регрессии правил, а не качество на реальном вредоносном ПО. Нулевая доля FP на небольшом наборе не гарантирует отсутствие FP в других приложениях.
Интервал Wilson условен: предполагает независимые наблюдения; этот corpus неслучаен, а упаковочные варианты зависимы.

## REAL_APP · 19 файлов

Время на этом запуске: median 217 мс; p95 1015 мс. Включает чтение SHA-256; зависит от JVM, кэша и устройства.

### Обнаружение = «Высокий риск»

| Метрика | Значение |
|---|---|
| Ложные срабатывания (FPR) | 5.3% (1 из 19) |
| FPR: 95% интервал Wilson | 0.9% – 24.6% |
| Пропуски (FNR) | — (0 из 0) |
| Точность (precision) | 0.0% |
| Полнота обнаружения (recall) | — |
| Неполный анализ | 0.0% (0 из 19) |

### Обнаружение = «Нужно внимание» или «Высокий риск»

| Метрика | Значение |
|---|---|
| Ложные срабатывания (FPR) | 26.3% (5 из 19) |
| FPR: 95% интервал Wilson | 11.8% – 48.8% |
| Пропуски (FNR) | — (0 из 0) |
| Точность (precision) | 0.0% |
| Полнота обнаружения (recall) | — |
| Неполный анализ | 0.0% (0 из 19) |

В этом запуске реальные вредоносные APK отсутствуют: FNR на реальном вредоносном ПО не измерен.

## Файлы, на которые стоит посмотреть

| Файл | Разметка | Результат | Балл | Сработавшие правила |
|---|---|---|---|---|
| com.duckduckgo.mobile.android_53011000.apk | benign | Нужно внимание | 48 | COMBO_DATA_EXFIL, HARDCODED_PUBLIC_IP, INSTALL_PACKAGES, DEVICE_IDS, MIC_RECORD |
| de.blinkt.openvpn_225.apk | benign | Нужно внимание | 40 | HIDDEN_PAYLOAD, COMBO_ROOT_TOOLKIT, EXPORTED_UNPROTECTED_PROVIDER, ROOT_COMMANDS, SHELL_EXEC |
| eu.faircode.email_2341.apk | benign | Нужно внимание | 49 | COMBO_DATA_EXFIL, SUSPICIOUS_DOMAINS, HARDCODED_PUBLIC_IP, SHELL_EXEC, CONTACTS_ACCOUNTS |
| org.kde.kdeconnect_tp_13703.apk | benign | Высокий риск | 96 | COMBO_BANKER_ACCESSIBILITY, COMBO_SMS_STEALER, COMBO_OTP_INTERCEPT, COMBO_SMS_FRAUD, ACCESSIBILITY_SERVICE |
| org.totschnig.myexpenses_892.apk | benign | Нужно внимание | 45 | COMBO_DATA_EXFIL, HARDCODED_PUBLIC_IP, SHELL_EXEC, CONTACTS_ACCOUNTS, CLIPBOARD_READ |
