# हिंदी में शुरुआत

Sekisho आपके कंप्यूटर पर चलता है। यह AI एजेंट के skills, MCP सर्वर और कोड की जाँच करता है, और एजेंट के हर टूल कॉल पर आपकी policy लागू करता है।
यह prompt injection को पूरी तरह नहीं रोकता। साफ़ रिपोर्ट इस बात का सबूत नहीं है कि कोई skill सुरक्षित है।

## 1. इंस्टॉल करें

```sh
cargo install --locked --git https://github.com/abhishekbiswas772/sekisho sekisho
```

Rust नहीं है? Linux या macOS का प्रोग्राम [Releases](https://github.com/abhishekbiswas772/sekisho/releases/latest) से लें। Windows पर यह केवल WSL में चलता है।

## 2. प्रोजेक्ट की जाँच करें

```sh
cd your-project
sekisho scan all          # skills, MCP config और कोड
sekisho scan installed    # जो आपके home फ़ोल्डर से हर प्रोजेक्ट में लोड होता है
```

नतीजे के अंत में `verdict` आता है:

| Verdict | Exit code | मतलब |
|---|---|---|
| `clean` | 0 | कुछ नहीं मिला |
| `review` | 0 | कुछ मिला है, देख लें |
| `block` | 1 | गंभीर समस्या है, पहले उसे ठीक करें |
| `incomplete` | 3 | कुछ पढ़ा नहीं जा सका, इसलिए इसे साफ़ न मानें |

`sekisho-report.md` में हर समस्या और उसे ठीक करने का तरीका लिखा होता है।

## 3. एजेंट पर पहरा लगाएँ

```sh
sekisho init --agent claude
```

यह प्रोजेक्ट में एक policy और जाँच की फ़ाइलें जोड़ता है और किसी मौजूद फ़ाइल को नहीं बदलता। एजेंट की settings यह नहीं छूता: हुक के लिए क्या जोड़ना है,
यह `sekisho hook --print-settings` बताता है। दूसरे एजेंट के लिए [यह पेज](agents.md) देखें।

इसके बाद हर टूल कॉल पर चार में से एक फ़ैसला होता है: `allow` (चलने दो), `modify` (बदलकर चलने दो), `ask` (आपसे पूछो) या `deny` (रोको)।

## 4. मंज़ूरी दें या रोकें

```sh
sekisho inbox     # मंज़ूरी के अनुरोध यहाँ दिखते हैं
sekisho pause     # सारे टूल कॉल तुरंत बंद
sekisho resume    # फिर से चालू
```

मंज़ूरी केवल टर्मिनल में बैठा व्यक्ति दे सकता है, एजेंट नहीं। हाँ कहने से पहले पूरा अनुरोध पढ़ें।

## 5. निजी डेटा

आधार, PAN, GSTIN, IFSC, UPI, वोटर ID, ABHA, कार्ड नंबर, ईमेल और फ़ोन नंबर पहचाने जाते हैं और छिपाए जा सकते हैं। नाम और पते
[चालू करने पर](names.md) ही देखे जाते हैं। DPDP क़ानून के विषयों के हिसाब से लॉग की रिपोर्ट:

```sh
sekisho audit export --output audit.json
sekisho audit report audit.json --framework dpdp
```

यह रिपोर्ट क़ानूनी सलाह नहीं है।

सभी कमांड [यहाँ](commands.md) हैं (अंग्रेज़ी में)।
