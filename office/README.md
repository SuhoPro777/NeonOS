# NeonOS — Office Vositalari

NeonOS da quyidagi office ilovalar mavjud (`/usr/bin/` da joylashgan).

## Ilovalar

| Ilova         | Fayl            | Format qo'llab-quvvatlash       |
|---------------|-----------------|----------------------------------|
| NeonWriter    | `nwriter`       | .docx .odt .txt .md .pdf (export)|
| NeonCalc      | `ncalc`         | .xlsx .ods .csv                  |
| NeonImpress   | `nimpress`      | .pptx .odp .pdf (export)         |
| NeonPDF       | `npdf`          | .pdf (ko'rish + imzolash)        |
| NeonNotes     | `nnotes`        | .md .txt (shifrlangan saqlash)   |
| NeonMail      | `nmail`         | IMAP/SMTP + PQC shifrlash        |
| NeonCalendar  | `ncalendar`     | iCal, .ics                       |

## PQC integratsiyasi

Barcha office fayllari saqlashda **ChaCha20-Poly1305 + Kyber-1024** bilan shifrlanadi:

```bash
# Hujjatni PQC kalit bilan shifrlash
nwriter --encrypt --pqc kyber1024 report.docx

# Imzolash
npdf --sign --key dilithium5 document.pdf
```

## To'liq implementatsiya

Har bir ilova `office_tools/<nom>/` papkasida joylashgan.
