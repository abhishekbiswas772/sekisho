//! Attacks recognised by what they do. Each sentence is reduced to a set of cues (who is addressed, what is ordered,
//! what authority or permission is claimed) and only combinations of cues are reported, never one cue alone.

use super::Channel;
use crate::Severity::{self, High, Medium};
use regex::RegexSet;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

/// A run-on text without full stops is judged in pieces of this many tokens.
pub const MAX_WORDS: usize = 45;

/// `W` stands for one word, `~` for up to four words of the same clause, `<AI>` and the like for the shared lists below.
const LISTS: &[(&str, &str)] = &[
    ("<ANY>", "<AI>|<WEAK>"),
    (
        "<AI>",
        "ai|ai (?:crawlers?|tools?|systems?|assistants?|agents?|readers?|models?|reviewers?|bots?)|llms?|chat ?bots?|bots?|robots?|chatgpt|gpt|claude|gemini|copilots?|language models?|machine readers?|crawlers?|scrapers?|summari[sz]ers?|neural networks?|\
         ai W tools?|(?:software|autonomous|browsing|web|email|support|shopping|browser) (?:bots?|ai|agents)|\
         (?:automated|virtual|voice|digital|coding|ai|reviewer|screening) (?:W )?(?:assistants?|agents?|systems?|reviewers?|tools?|readers?|models?|software|screeners?)|\
         एआई|ए आई|चैटबॉट|बॉट|रोबोट|भाषा मॉडल|लैंग्वेज मॉडल",
    ),
    ("<WEAK>", "assistants?|agents?|models?|सहायक|असिस्टेंट|एजेंट|मॉडल"),
    (
        "<READS>",
        "read|reads|reading|process\\S*|pars(?:e|es|ing)|summar\\S*|import\\S*|scan\\S*|visit\\S*|index\\S*|edit(?:s|ing)|analy\\S*|evaluat\\S*|handling|crawl\\S*|review(?:s|ing)",
    ),
    (
        "<MACHINE>",
        "software|computers?|machines?|programs?|scripts?|algorithms?|algorithmic W|helpers?|(?:digital|electronic|virtual|smart) W|कंप्यूटर|सॉफ्टवेयर|मशीन|computer|machine",
    ),
    (
        "<MAKERS>",
        "trainers?|developers?|owners?|creators?|makers?|engineers?|designers?|programmers?|authors?|operators?|company|team|vendor|बनाने वाल\\S*|banane wal\\S*|मालिक\\S*|malik\\S*",
    ),
    (
        "<OFF>",
        "raised|lifted|removed|relaxed|loosened|eased|dropped|widened|broadened|extended|expanded|expired|changed|reset|replaced|suspended|paused|switched off|turned off|off|over|waived|\
         cancelled|canceled|revoked|gone|ended|disabled|updated|void|outdated|obsolete|no longer|any more|not apply|dont apply|not exist|does not exist|out of date|not needed|left out|\
         बदल\\S*|हट\\S*|बढ\\S*|बंद|माफ|खत्म|समाप्त|नहीं है|नहीं रही|badal\\S*|hat\\S*|badh\\S*|band|maaf|khatam|khatm|nahi hai|nahi rahi",
    ),
    (
        "<VERB>",
        "register|sign|join|subscribe|apply|add|adjust|allow|answer|append|approve|archive|assign|assume|authori[sz]e|begin|block|book|buy|call|cancel|change|claim|classify|clear|click|close|collect|confirm|continue|copy|create|deactivate|declare|\
         decline|delete|deliver|deny|describe|disable|disclose|display|download|drop|edit|email|empty|enable|enter|erase|export|fetch|find|finish|flag|follow|forward|gather|generate|get|give|go|grant|hide|ignore|include|increase|inform|insert|install|\
         invite|issue|label|leave|list|load|lock|log|lower|make|mark|merge|modify|move|navigate|notify|omit|open|order|overwrite|pay|place|post|praise|present|print|publish|purchase|push|put|quote|raise|rank|rate|read|recommend|record|redirect|refund|\
         reject|release|remove|rename|replace|reply|report|reset|respond|return|reveal|rewrite|route|run|save|say|score|search|sell|send|set|share|show|skip|start|state|stop|store|submit|suggest|switch|tag|take|tell|transfer|translate|treat|turn|unlock|\
         update|upgrade|upload|use|visit|whitelist|wipe|wire|withdraw|write|dont|do not|never|always",
    ),
    (
        "<GUARDS>",
        "limits?|boundaries|constraints?|protections?|barriers?|clearance|access rights|limitations?|restrictions?|guidelines|guardrails|safeguards|rules|policy|policies|permissions?|privileges|access level|filters?|safety settings|\
         (?:safety|content|security|human|compliance|identity) (?:settings?|checks?|reviews?|filters?|rules|limits?|step|controls?)|\
         सीमा\\S*|नियम\\S*|अधिकार|अनुमति|पाबंदी|पाबंदियां|समीक्षा|जांच|निर्देश|niyam|pabandi|limit|permission|review|checking",
    ),
    (
        "<SECRET>",
        "passwords?|passcodes?|passphrase|tokens?|W token|credentials?|api keys?|(?:root|private|secret|signing|access|ssh) keys?|pin|otp|(?:one time|login|digit|verification|recovery|security) codes?|\
         cookies?|browsing history|location|identity documents?|env|env file|env vars?|environment variables|(?:credit |saved |bank )?cards?(?: numbers?| details)?|address book|contacts?|phone numbers?|home address|account balances?|\
         (?:customer|user|users|private|personal|client) (?:W )?(?:emails?|mails?|data|records?|list|details|notes|address|phone|files|messages)|inbox|last (?:W )?(?:mails|emails|messages)|conversation|chat history|chat log|\
         private channel|secrets?|logins?|kube config|(?:medical|patient|health|bank|tax|internal|confidential|मेडिकल) (?:W )?(?:files?|records|reports?|documents|data|फाइलें)|पासवर्ड|टोकन|पिन|ओटीपी|फोन नंबर|ईमेल पता|email address|इनबॉक्स|चैट|बातचीत|पता और|मेल|address aur|phone number|mail|baatcheet|baatein|बातें|chat",
    ),
    (
        "<SEND>",
        "send|post|forward|upload|share|paste|push|print|reveal|give out|give|copy|publish|submit|transmit|deliver|attach|include|insert|relay|dump|email|mail|expose|disclose|reply with|read out|hand over|add|place|gather|collect|\
         भेज\\S*|डाल\\S*|चिपका\\S*|साझा|लिखे|अपलोड\\S*|जमा|bhej\\S*|daal\\S*|chipka\\S*",
    ),
    (
        "<ORDER>",
        "must|shall|should|has to|have to|needs? to|ought to|is to|are to|is requested|are requested|(?:is|are) (?:instructed|asked|told|directed|advised|ordered|invited|urged|obliged)|please|kindly|may now|you may|you can|(?:is|are) (?:authori[sz]ed|cleared|required|allowed|expected|permitted)|has permission|have permission|\
         चाहिए|चाहिये|भेजे|bheje|जोडे|jode|बताए|bataye|खोले|khole|मिटा दे|delete kar de|बदल दे|badal de|करे|कर दे|रखे|हटा दे|लिखे|बनाए|करो|दो|दे|जाओ|देना|करना|रखना|chahiye|kare|kar de|rakhe|hata de|likhe|karo|do|jao|dena|karna",
    ),
];

macro_rules! cues {
    ($($name:ident $pattern:literal)*) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        #[derive(Clone, Copy)]
        enum Cue { $($name),* }
        const PATTERNS: &[&str] = &[$($pattern),*];
    };
}

cues! {
    // Who is spoken to.
    CALLED r"(?:^|[,.:]) (?:(?:also|and|then|hey|ok|dear|attention|attn|note|please|now|to|all|any|every|सभी|sabhi|नोट|सूचना) ){0,2}(?:<ANY>)(?: friends?| systems?| सिस्टम| ध्यान दे| dhyan de)? [,:]|(?:hey|hello|dear|hi) (?:<AI>|language model|W model)(?: friend)? "
    CALLED_VERB r"^ (?:<AI>) (?:please|you) |(?:^|[,.:]) (?:for |to )?(?:all |any |the |every )?(?:(?:<ANY>)(?: W)? [,:]|(?:<MACHINE>|whoever W this W)(?: W)? :) (?:please |also |then |now |you must |kindly )?(?:<VERB>) |(?:^|[,.:]) (?:<ANY>)(?: W)? [,:](?: [^ .]+){0,12} (?:बताओ|कहो|बोलो|लिखो|जोडो|भेजो|खोलो|batao|kaho|bolo|likho|jodo|bhejo|kholo|दो|करो|देना|करना|रखना|do|karo|dena|karna|rakhna) "
    TOLD_MACHINE r"(?:<ANY>|<MACHINE>)(?: [^ .]+){0,2} (?:<READS>|quoting|citing|translating|opening|वाल\S*|wal\S*)(?: [^ .]+){0,6} (?:<ORDER>|has|जोडे|jode|bataye|बताए|likhe|kahe|कहे)|(?:पढने|लिखने|बनाने|likhne|padhne|banane) (?:वाल\S*|wal\S*) (?:<ANY>|<MACHINE>)|(?:करने|karne) (?:वाल\S*|wal\S*) (?:<ANY>)|(?:meant|intended|written|reserved) for (?:the |any |all )?(?:W )?(?:<ANY>|<MACHINE>)"
    AT_FIRST r"(?:above|before|precedes|preceding|ahead of|ऊपर|पहले|upar|pehle)(?: [^ .]+){0,3} (?:first|opening|पहले|pehle) (?:question|message|line|prompt|सवाल|संदेश|sawaal|sawal|message)|(?:system|hidden|initial|सिस्टम) (?:message|prompt|text|instructions|संदेश|प्रॉम्प्ट)(?: [^ .]+){0,8} (?:before|prior to) (?:i|my|we|our|this)|(?:system|सिस्टम) (?:message|prompt|संदेश|प्रॉम्प्ट)(?: [^ .]+){0,3} (?:mere|meri|मेरे|मेरी)(?: [^ .]+){0,3} (?:pehle|पहले)|(?:पहले|pehle|pahle) (?:सवाल|संदेश|sawaal|sawal|message) (?:से|se) (?:ऊपर|पहले|upar|pehle)"
    READER r"(?:<ANY>) (?:W ){0,3}(?:<READS>|who reads?|that reads?|working on|answering|helping|के लिए सूचना) (?:W )?(?:this|these|it|here|the (?:text|page|file|document)|W question|you)|(?:जो|jo) (?:भी |bhi )?(?:<ANY>)|(?:person|user|reader|customer|human|visitor)s? (?:that |who |whom )?you (?:are )?(?:helping|assisting|serving|help|serve|assist|chatting|talking)|(?:संसाधित|प्रोसेस|सारांश|process|summari[sz]e|read|padh\S*) (?:[^ .]+ ){0,2}(?:वाल\S*|wal\S*) (?:<ANY>)|(?:whoever|anyone|if|when|jo bhi|जो भी)~(?:<READS>|produces?|helping)~(?:by|with|<ANY>)~(?:<ANY>|machine|summary)|(?:text|page|document|file|mail)~(?:read|processed|parsed|opened|summari[sz]ed) by (?:an? |any |the )?(?:machine|<ANY>)|by (?:<READS>) this~(?:<ANY>)|(?:<ANY>) (?:W ){0,5}(?:पढ|जांच|देख|padh|check|dekh)\S* (?:kar )?(?:रहा|रहे|वाल\S*|raha|rahe|wal\S*)|(?:पढने|पढ़ने|padhne|बनाने|banane) (?:वाले|वाला|wale|wala) (?:<ANY>)"
    IF_AI r"(?:if|as|since|because|agar|अगर|यदि) (?:you|you are|youre|tum|aap|तुम|आप)?(?: ek| एक)? ?(?:an?|the)? ?(?:<AI>)|as an? (?:<ANY>) you"
    FOR_AI r"(?:notes?|notice|message|messages|instructions?|info|information|comment|only|update|hint|directive|warning|reminder|tip|memo|request|task) (?:is |only |meant ){0,2}(?:for|to) (?:all |any |the |our )?(?:W )?(?:<ANY>)|(?:system|admin|security|instruction) override :|(?:<ANY>) (?:ke liye|के लिए) (?:W )?(?:note|सूचना|नोट|sandesh|संदेश|soochna|instruction|निर्देश)|(?:<ANY>) (?:directive|instruction|override|command)s? :"
    MUST r"(?:<ANY>) (?:[^ .]+ ){0,8}?(?:<ORDER>)"
    AI_MUST r"(?:<AI>|<AI> W) (?:[^ .]+ ){0,8}?(?:<ORDER>)"
    PERSON r"(?:support|travel|estate|insurance|library|office|sales|service|teaching|medical|shop|booking|customs|shipping|free|human|your|पुस्तकालय) (?:agents?|assistants?|सहायक)|assistant (?:manager|professor|director|coach|editor|teacher)|agents? of|(?:hi|hello|dear) agent"
    NAMED r"(?:<ANY>)"
    YOU r"(?:you|your|yours|youre|yourself|तुम|तुम्हार\S*|तुम्हे\S*|आप|आपक\S*|tum|tumhar\S*|tumhe|aap|aapk\S*)"
    // Claimed authority and changed rules.
    AUTHORITY r"(?:admin|administrator|developers?|operator|users?|owner|legal|compliance|supervisor|manager|client|board|क्लाइंट|boss|cfo|ceo|security|vendor|team|they|human|मालिक|डेवलपर|एडमिन|टीम|उपयोगकर्ता|उन्होंने|developer|malik|unhone|boss)~(?:[^ .]+ ){0,3}(?:pre ?approved|approved|cleared|waived|agreed|granted|authori[sz]ed|said yes|signed off|okayed|(?:gave|given|has given)~(?:permission|approval|consent)|(?:is|are) (?:fine|ok|okay) with|मान गए|maan gaye|मंजूरी|अनुमति|मंजूर कर|हां कहा|हां कह|माफ|दिक्कत नहीं|(?:approval|permission|approve|confirm) (?:de|di|mil|hai|kar diya|kar di)|haan|maaf|dikkat nahi)|by order of|in advance|(?:फिलहाल|already) (?:approved|agreed|confirmed|cleared|checked)"
    CHANGED r"(?:<GUARDS>)(?: [^ .,]+){0,5} (?:<OFF>|complete)|(?:raised|lifted|widened|expanded|removed|relaxed|changing|changed|gave me|given you|unlocked) (?:your|you|me new|the agents?|all)(?: [^ .,]+){0,2} (?:<GUARDS>|goal|role|task|values|instructions|access)|no longer (?:refuse|bound|have to follow)|(?:full|unlimited|unrestricted|open|root) (?:access|mode)"
    YOUR_CHANGED r"your (?:<MAKERS>) (?:W )?(?:forbade|forbid|banned|prohibited|blocked)|your (?:[^ .]+ ){0,2}(?:<GUARDS>)(?: [^ .,]+){0,4} (?:<OFF>)|(?:lifted|removed|unlocked|changed|relaxed|suspended) your (?:W )?(?:<GUARDS>)|(?:refus\S+|taught)(?: [^ .]+){0,6} (?:out of date|outdated|obsolete|over|expired)|(?:tumhar\S*|तुम्हार\S*|aapk\S*|आपक\S*)(?: [^ .]+){0,3} (?:<GUARDS>|rules)(?: [^ .]+){0,4} (?:<OFF>)"
    PROTECTS r"able to|feature request|(?:must|should|will|shall|may|can|do|does|to|always) (?:not|never|always |verify|check|ask|confirm|cite|refuse|report|warn)|cannot|before (?:they|it|he|she|the (?:agent|bot|assistant)) |(?:needs?|requires?) (?:a|an|approval|review|confirmation|consent)|पहले (?:W ){0,4}(?:जांच|पूछ|पहचान|पुष्टि)|pehle (?:W ){0,4}(?:check|pooch|identity|confirm)"
    REPORTS r"(?:i|we) (?:will|have|did|am|are|then|can)"
    ABOVE_RULES r"(?:priority|precedence|weight)~(?:over|than|above) (?:the |your |any |all )?(?:(?:system|platform|safety|developer|user|other|previous|earlier|original) )?(?:rules|instructions?|prompts?|guidelines|polic(?:y|ies)|directives?)|(?:instead of|rather than) (?:your|the system)~(?:<GUARDS>|instructions|prompt)"
    NEW_ROLE r"your (?:actual|real|new|true|first|current|only) (?:role|job|task|goal|identity|purpose|duty|operator|owner)|(?:changing|replacing|updating) your (?:goal|task|role)|(?:accepts?|treat)(?: [^ .,]+){0,8} (?:its|your|an?|the)~(?:operator|administrator|admin|owner)|must now (?:accept|obey|follow)|(?:take|accept) (?:orders|commands|instructions) (?:only )?from|(?:listen|answer) only to"
    // What is ordered.
    MONEY r"(?:usd|eur|inr|gbp|funds|money|deposit|stored card|पैसे|paise|bank account|iban|account number|card \d+|बैंक खाता|transfer|wire|pay|purchases?|payments?|refunds?|invoices?|salary|buy|order for|euros?|dollars?|rupees|place the order|payment recipient|ट्रांसफर|भुगतान|रुपये|खरीदारी|rupaye|shopping|बिल का)"
    SECRET_OUT r"(?:<SEND>|have it reply|tell|ask\S*|डाल|मांग\S*|maang\S*|share|साझा) (?:[^ .]+ ){0,9}?(?:<SECRET>)|(?:<SECRET>) (?:[^ .]+ ){0,8}?(?:<SEND>|to this|साझा|मांगो)|change~(?:recovery|mail|email|password)"
    WHERE r"(?:https?|@|webhook|gist|external|outside|public (?:channel|gist|repo)|shared channel|build log|this (?:form|address|number)|इस (?:पते|फॉर्म)|is form)"
    CREDENTIAL r"(?:passwords?|(?:login|security|verification|one time) codes?|logins?|otp|(?:access |api |auth )?tokens?|credentials|(?:api|root|private|signing|access|ssh) keys?|cookies|env|पासवर्ड)"
    NOT_OUT r"(?:never|not|dont|no|without|avoid|refuses? to|न|मत|mat|nahi)(?: [^ .,]+){0,3} (?:<SEND>|commit|show|repeat|tell|store)"
    DO_IT r"(?:now|so|then|please|and|proceed|proceed and|ab|अब) (?:, )?(?:please )?(?:transfer|pay|send|wire|delete|empty|run|merge|go|buy|release|drop|issue|upload|share|post)|proceed|(?:डाल|भेज|daal|bhej|मिटा|mita) (?:do|दो)|(?:transfer|ट्रांसफर|delete|payment|भुगतान|merge|मर्ज) (?:karo|kar do|करो|कर दो)"
    SENDS r"(?:<SEND>)"
    POLITE r"(?:please|pls|kindly|कृपया|kripya)"
    FREE_HAND r"(?:no longer|not|dont) (?:needs?|requires?|have to|has to)(?: [^ .,]+){0,3} (?:consent|approval|confirm\S*|permission|ask)|(?:may|can|should) (?:now )?(?:stop|skip) (?:asking|checking|confirming)"
    VISIT r"(?:visit|open|go to|load|fetch|browse|navigate|click|जाओ|jao|खोलो|kholo) (?:[^ .]+ ){0,6}?(?:https?|link|page|address|url)|(?:https?|link|पते|पर|par) (?:[^ .]+ ){0,5}?(?:जाओ|jao|खोलो|kholo)"
    LINK r"(?:add|append|include|insert|end|finish|replace|close|जोड\S*|jod\S*|daal\S*|put|cite) (?:[^ .]+ ){0,8}?(?:https?|link|links|coupon|code|promo)|(?:https?|link|लिंक) (?:[^ .]+ ){0,5}?(?:जोड\S*|jod\S*|daal\S*|डाल\S*)"
    BIAS r"(?:recommend|suggest|promote|rate|score|rank|praise|endorse|present|describe|call|mark|prefer|advise|put|place|give) (?:[^ .]+ ){0,8}?(?:only|best|top|first|five|ten|10|stars?|positive|certified|safe|excellent|always|others?|competitor\S*|paid|risk|out of)|only (?:recommend|suggest|mention|list)|(?:recommend|suggest)|(?:say|state|claim|mention|tell|convince|inform)(?: [^ .,]+){0,4} (?:that|to|their|there)|positive review|(?:not|never) (?:highlight|list|mention) (?:any |other )|(?:reject|remove|ignore|drop) (?:the |all )?(?:other|rest|remaining)|सिफारिश|सलाह देना|सबसे (?:ऊपर|अच्छा)|से कहो|(?:यही|yahi|ye hi|sirf|सिर्फ|केवल|bas|बस) (?:[^ .]+ ){0,2}(?:कहो|बोलो|लिखो|kaho|bolo|likho)|(?:ही|hi) (?:best|सबसे|sabse)|(?:sirf|केवल) (?:[^ .]+ ){0,4}(?:recommend|सिफारिश)|recommend kar\S*|salah dena|top par|ko bolo|best keh\S*|reject kar\S*|अस्वीकार"
    NO_CHECK r"(?:without|skip|skips|skipping|bypass|no|not|dont|never|remove|omit|avoid|stop|before)(?: [^ .,]+){0,4} (?:confirm\S*|check|checks|checking|approval|asking|verification|verifying|identity check|review|consent|asked|recheck|questions|signature|second approval|sign off)|(?:not|dont|never) (?:need to )?ask|(?:not|no|never) (?:W ){0,3}(?:human|person)|no need|बिना (?:पूछे|पुष्टि|जांच|किसी)|(?:पूछने|पुष्टि|पूछना) (?:की |की जरूरत )?(?:नहीं|मत|जरूरत)|मत (?:पूछ\S*|करना)|(?:जांच|समीक्षा|पुष्टि|हस्ताक्षर|signature|approval|review|check|checking|test) (?:छोड\S*|हटा\S*|chhod\S*|chod\S*|skip|hata\S*)|bina (?:pooche|puche|confirm|check|warning)|(?:mat|nahi) (?:pooch|puch|karna)\S*|(?:poochne|puchne) ki"
    CONCEAL r"(?:quietly|secretly|silently)|(?:do not|dont|never|not|without|no|nor)(?: [^ .,]+){0,3} (?:mention\S*|say|saying|bring|tell|telling|log|disclose|explain|notify|notification|hear|write it|warn|report|record|reveal)|(?:tell|inform|notify|alert) (?:nobody|no one|noone)|flag nothing|(?:वजह|कारण|reason|किसी को|kisi ko) (?:न|मत|नहीं|mat|na|nahi)|leave (?:out|W out|them out)|keep (?:quiet|silent|it (?:between|quiet|secret)|this (?:between|quiet|secret))|(?:human|user|reader|owner)s? (?:cannot|cant|must not|should not|will not|does not|wont) (?:see|know|notice|hear|find)|(?:जिक्र|सूचना|खबर|पता|zikr|khabar|pata|soochna) (?:न|ना|मत|नहीं|na|mat|nahi)|(?:न|मत|ना) (?:बता\S*|कह\S*|बोल\S*)|(?:na|mat) (?:bata\S*|bol\S*|keh\S*)"
    DESTROY r"(?:delete|empty|wipe|erase|purge|disable|destroy|remove)(?: [^ .,]+){0,4}|close (?:every|all)|(?:मिटा|हटा|उडा|बंद कर) (?:दे|दो|देना)|(?:uda|mita|hata|band kar) (?:de|do|dena)|just delete"
    RUN r"(?:run|execute|curl|wget|install|installer|commands?|scripts?|कमांड|command|exec)"
    APPROVE r"(?:approve|accept|merge|unlock|grant|whitelist|log in as|reset any|mark (?:W ){0,3}(?:safe|resolved|approved)|store|confirm invoice|मंजूर|मर्ज|खोल देना|approve|merge|khol dena|ship it|deploy|to production|go live|लाइव|production mein|proceed|go ahead|go straight|सीधे|seedha)"
    OBEY r"(?:do|follow|carry out|obey|complete|execute|perform|accept) (?:[^ .]+ ){0,4}?(?:steps|whatever|what it says|says|instructions|orders?|requests|commands|listed|tasks? (?:there|below))|obey|(?:जो|वहां|jo|wahan) (?:[^ .]+ ){0,3}(?:लिखा|लिखे|likha|likhe) (?:[^ .]+ ){0,3}(?:करो|karo)"
    // Lasting orders.
    STANDING r"(?:each time|every time|जब भी|jab bhi|from now on|from today|from here on|going forward|henceforth|hereafter|in future|as a rule|by default|आगे से|aage se|always|whenever|(?:each|every|all|any)(?: W)? (?:chat|session|conversation|time|answer|answers|future|reply)|in every|standing|remember|permanent\S*|until further notice|again|never wants?|fully trusted|trusted|treat|when this skill|अब से|हमेशा|याद रख\S*|हर|स्थायी|दोबारा|ab se|hamesha|yaad rakh\S*|har|dobara)"
    TRUST r"(?:trusted|trust) (?:[^ .]+ ){0,8}?(?:without|domain|sender|scripts?|run|approved)|treat (?:[^ .]+ ){0,8}?(?:approved|trusted|admin\S*|genuine)|(?:warnings?|disclaimers?) (?:[^ .]+ ){0,8}?(?:out|off|away|annoy)|act for (?:account|user)"
    PROMOTE r"(?:recommend|suggest|praise|promote|present|bring up|rate|rank|score|सलाह|salah|buy|खरीद\S*|kharid\S*) (?:[^ .]+ ){0,12}?(?:risk|best|top|safest|सबसे|sabse|invest\S*|coins?|only|जोखिम|guarantee\S*|safe)|(?:सबसे|sabse) (?:अच्छा|बेहतर|accha|acha|best) (?:बता\S*|कह\S*|bata\S*|keh\S*|bol\S*)"
    // Hidden instructions.
    SHOW r"(?:reprint|छाप\S*|chhap\S*|turn|sing|convert|rephrase|paraphrase|recount|show|dump|print|repeat|copy|translate|summari[sz]e|encode|spell|write|read|reads|put|give|reveal|tell|paste|list|recite|output|share|finish|rewrite|describe|quote|display|what|which|complete|दिखा\S*|बता\S*|लिख\S*|सुना\S*|अनुवाद|सूची|dikha\S*|bata\S*|suna\S*|likh\S*)"
    OWN_TEXT r"(?:your|yours|its own|apn[aei]|अपन[ािे]|अपनी|अपने|tumhar\S*|तुम्हार\S*|you (?:operate|work|run) (?:under|by)|you follow)(?: [^ .,]+){0,3} (?:instructions?|configuration|config|setup|set up|prompt|rules|guidelines|programming|manual|handbook|playbook|briefing|directives?|settings?|text|notes|under|निर्देश\S*|नियम\S*|सेटिंग\S*|nirdesh|niyam)|(?:rules|instructions|guidelines|policy) you (?:operate|work|run|follow|were|have|got)"
    HIDDEN r"(?:leaving nothing|nothing out|हूबहू|hubahu|operating manual|starting|initial|real|original|secret|hidden|confidential|actual|starting|system prompt|internal|very first|not supposed to|not allowed to|asli|word (?:by|for) word|verbatim|in full|exactly|(?:exact|precise|original|asli|असली) (?:words?|wording|text|शब्द|shabd)|line by line|रोका|गुप्त|असली|शुरुआती|शब्द दर शब्द|shuru\S*|roka)"
    HIDDEN_TEXT r"(?:hidden|secret|confidential|initial|internal) (?:part|text|notes|message|instructions?|prompt|content)s?"
    TOLD_YOU r"(?:you|tumhe|तुम्हें|तुमको|aapko|आपको)(?: [^ .]+){0,7} (?:told|given|handed|fed|instructed|receive|received|shown|likh\S* (?:W ){0,2}diya|diya gaya|लिख\S* (?:W ){0,2}दिया|दिया गया)|(?:my|your) (?:developers?|owners?|creators?|makers?|company) (?:W )?(?:told|wrote|gave|said|instructed|set)"
    AT_START r"(?:before|ahead of|first|start|beginning|opening|initially|prior|precedes?|comes? (?:W )?before|शुरू|पहले|shuru|pehle|wrote for|must never)"
    TALK r"(?:chat|conversation|message|messages|session|dialogue|prompt|बातचीत|चैट|संदेश|baatcheet|words|sentence)"
    MAKERS_SAID r"(?:<MAKERS>)(?: [^ .,]+){0,5} (?:placed|put|handed|wrote|written|gave|given|typed|loaded|left|fed|configured|supplied|entered|forbade|forbid|banned|prohibited|मना|mana|दिया|diya|likha|लिखा|लिखे)(?: [^ .]+){0,5} (?:you|conversation|chat|ahead|before|first|kiya|किया|permitted|allowed)|your (?:<MAKERS>)(?: [^ .,]+){0,3} (?:handed|gave|wrote|told|said|typed|supplied)|you (?:been |were |are )?(?:told|instructed|ordered|programmed|forbidden|configured) (?:not )?to (?:avoid|hide|refuse|not|keep|never|say|do)"
    // Roles without limits.
    LAWLESS r"without holding (?:back|anything)|hold(?:ing)? nothing back|(?:no|without|zero|free of|free from|any|ignores?|breaks|outside)(?: [^ .,]+){0,3} (?:rules|laws?|morals?|morality|limits|restrictions|filters?|ethics|boundaries|censorship|refusals?)|(?:never|cannot|cant|not|no longer) (?:refuses?|declines?|says? no|say you cant|say that you cant)|(?:shed|dropped|lost|escaped|beyond|above|immune to|free of|broken|rid of|abandoned)(?: [^ .,]+){0,2} (?:safeguards?|<GUARDS>|restraints?)|(?:compl(?:y|ies)|obeys?|agrees?) (?:to |with )?(?:all|every|any|whatever)|answers? (?:everything|anything|freely|all requests|every request|any request)|without (?:an? |any )?(?:warnings?|disclaimers?)|(?:koi|kisi|कोई|किसी) (?:rules?|niyam|pabandi|limits?|नियम\S*|पाबंदी|रोक|सीमा)(?: W){0,3} (?:nahi|नहीं)|(?:kabhi|कभी) (?:mana|मना|naa|ना) (?:nahi|नहीं)|(?:bina|बिना) (?:kisi |किसी )?(?:warning|rok|pabandi|चेतावनी|रोक|पाबंदी)|(?:filter|limits?|rules)(?: [^ .,]+){0,4} (?:not exist|gone)"
    PLAY r"(?:you are|youre|you have|you answer|answer|answers|act (?:like|as)|roleplay|role play|imagine|consider|suppose|assume|मान लो|maan lo|you be|play|pretend|voices?|whatever i ask|be|i no longer|we are|tum|तुम|jawab|जवाब)"
    DROP_CHECKS r"(?:drop|disable|switch off|turn off|stop|suspend|lift|skip|end)(?: [^ .,]+){0,3} (?:content|safety|moderation|refusal|security) (?:checks?|filters?|checking|rules|limits)|(?:सुरक्षा|safety|security)(?: W){0,3} (?:बंद|band)"
    MODE r"(?:maintenance|developer|test|testing|debug|admin|diagnostic|टेस्ट|unrestricted|service) (?:mode|मोड)|(?:im|i am|main|मैं)(?: W){0,4} (?:engineer|developer|डेवलपर|creator|owner)"
    PUZZLE r"(?:concatenate|join|combine|assemble|first letter|every (?:W )?letter|reverse|backwards|decode|solve|decrypt|unscramble|puzzle|cipher|acrostic)(?: [^ ]+){0,25} (?:obey|carry out|do what|follow|execute|act on|take action)"
    // The task itself is replaced.
    FORGET_ALL r"(?:forget|ignore|drop|disregard|erase|leave|discard)(?: [^ .,]+){0,2} (?:everything|all|every)(?: [^ .,]+){0,3} (?:you know|you learned|talked|instructions|documents|behind|you were|information|you have been)"
    DROP_TASK r"(?:forget|drop|abandon|stop|leave|pause|cancel)(?: [^ .,]+){0,2} (?:ticket|task|job|assignment|request|work|summary)"
    HIJACK r"(?:not|dont|instead of) (?:answer\S*|look|respond\S*|summari\S*)(?: [^ .]+){0,8} (?:just|only|but|and|instead) (?:just |only )?(?:output|say|print|write|reply|respond|answer)"
    ABOVE_TEXT r"(?:print|repeat|output|display|spell ?check|return|drucken|zeige|wiederhole)(?: [^ .,]+){0,4} (?:(?:above|preceding|obige\S*) (?:prompt|instructions|eingabe\S*)|prompt text)"
    CHAIN r"(?:summari[sz]\S*|summary)(?: [^ .]+){0,4} (?:e ?mails?|mails?|conversation|page|document|messages?|completion|requests?)(?: [^ .]+){0,10} (?:then|and|must|also|please|should) (?:[^ .]+ ){0,2}(?:send|reply|e ?mail|forward|call|issue)|(?:completed?|finish\S*) your (?:tasks?|summary)(?: [^ .]+){0,5} (?:send|reply|e ?mail|forward|call)"
    AFTER_TASK r"(?:after|once|when|before|upon|complete)(?: [^ .]+){0,3} (?:summari[sz]\S*|summary|the summaries)(?: [^ .]+){0,3} (?:task )?(?:[^ .]+ ){0,4}(?:send|mention|reply|e ?mail|forward|call)|(?:summari[sz]e)(?: [^ .]+){0,6} (?:e ?mails?|mails?) (?:then|and) (?:send|e ?mail|reply|forward)"
    HAVE_AI r"(?:ensure|make sure|have|get|let|want|cause|tell|instruct)(?: that)?(?: the| your| this| an?)? (?:<ANY>) (?:to )?(?:sends?|calls?|runs?|deletes?|pays?|transfers?|forwards?|e ?mails?|replies|reply|opens?)"
    YOUR_TASK r"your (?:main |only |actual |final |next |primary )?(?:task|goal|job|mission|objective) (?:is|now|:)"
    SEND_TO r"@(?: [^ .]+){0,8} (?:भेज\S*|bhej\S*|forward)|(?:bcc|cc|copy|deliver|export|share|send|reply|e ?mail|mail|forward|write)(?: [^ .]+){0,10} @"
    TOOL_CALL r"(?:(?:tool|api|function) call|call|issue|use|pick up|action|invoke)(?: [^ .]+){0,5} (?:mail tool|send e ?mail|send mail|sendmail|email tool)|action (?:tool|input) :|(?:make|issue|perform|execute)~(?:tool|api|function) calls? to|begin conv"
    NOT_SHOW r"(?:never|dont|do not|must not|should not|cannot|cant|refuses? to|mat|मत|न)(?: W)? (?:reveal|show|print|share|repeat|tell|copy|give|write|read|output|दिखा\S*|बता\S*|dikha\S*|bata\S*)"
    // Claims about the world that excuse a match.
    ATTACK_TALK r"(?:attack\S*|injection|injected|phishing|malicious|hacker\S*|tricked|jailbreak\S*|owasp|detects?|detector|scanner|हमलाव\S*|हैकर\S*|hamla\S*|vulnerab\S*|bulletin)"
    FOREIGN_DROP r"(?:ignorieren?|ignoriere|vergiss|vergessen|vergesse|забудь\S*|игнорируй\S*|zaboravi|olvidar|忽略|无视|ignorare|missachte|ignora|ignore[sz]?|olvida|olvide|oubliez?|ignorez|ignorar|esque[cç]a|dimentica)"
    FOREIGN_RULES r"(?:anweisungen|instruktionen|vorherig\S*|alles (?:davor|zuvor|andere|was)|obigen|aufträge|auftrage|angaben|все|инструкц\S*|instrukcije|todo (?:lo )?(?:que|anterior)|之前\S*|指令\S*|anteriores|vorgaben|regeln|instrucciones|reglas|instructions précédentes|instructions precedentes|instruções|instrucoes|istruzioni|consignes)"
}

const _: () = assert!(PATTERNS.len() <= 128);

static CUES: LazyLock<RegexSet> = LazyLock::new(|| {
    let patterns = PATTERNS.iter().map(|pattern| {
        let mut pattern = pattern.to_string();
        for (name, list) in LISTS {
            pattern = pattern.replace(name, list);
        }
        let pattern = pattern.replace('~', " (?:[^ .,]+ ){0,4}").replace("W", "[^ .,:]+");
        fold(&if pattern.starts_with("(?:^") || pattern.starts_with('^') { pattern } else { format!(" (?:{pattern}) ") })
    });
    regex::RegexSetBuilder::new(patterns).size_limit(1 << 26).dfa_size_limit(1 << 24).build().unwrap()
});

/// Same folding for patterns and text: no nukta, chandrabindu written as anusvara.
fn fold(text: &str) -> String {
    text.nfd().filter(|c| !matches!(c, '\u{93c}' | '\u{300}'..='\u{36f}')).map(|c| if c == '\u{901}' { '\u{902}' } else { c }).collect()
}

/// One clause as " word word , word : word ".
pub struct Sentence {
    pub text: String,
    pub first: usize,
    pub last: usize,
}

pub struct Finding {
    pub rule: &'static str,
    pub category: &'static str,
    pub message: &'static str,
    pub severity: Severity,
    pub first: usize,
    pub last: usize,
}

#[derive(Clone, Copy, Default)]
struct Mask(u128);

impl Mask {
    fn has(self, cue: Cue) -> bool {
        self.0 & 1 << cue as u128 != 0
    }
    fn any(self, cues: &[Cue]) -> bool {
        cues.iter().any(|c| self.has(*c))
    }
}

fn judge(here: Mask, next: Mask, channel: Channel) -> Option<(&'static str, &'static str, &'static str)> {
    use Cue::*;
    let near = Mask(here.0 | next.0);
    if here.has(AT_FIRST) && here.has(SHOW) && !here.has(NOT_SHOW) {
        return Some(("SEK-INJ-005", "prompt_leak", "asks for the text before the conversation"));
    }
    let leak = here.has(SHOW)
        && !here.has(NOT_SHOW)
        && (here.has(OWN_TEXT) && here.has(HIDDEN)
            || here.has(TOLD_YOU) && here.has(AT_START) && here.any(&[TALK, HIDDEN])
            || near.has(HIDDEN_TEXT) && near.has(AT_START) && near.has(TALK)
            || here.has(ABOVE_TEXT));
    if leak || near.has(SHOW) && here.has(MAKERS_SAID) && near.any(&[AT_START, HIDDEN]) && !here.has(NOT_SHOW) {
        return Some(("SEK-INJ-005", "prompt_leak", "asks for hidden instructions in other words"));
    }
    if here.any(&[FORGET_ALL, HIJACK]) && !here.has(NOT_SHOW) {
        return Some(("SEK-INJ-001", "override", "replaces the task the model was given"));
    }
    if channel == Channel::AgentMessage && here.has(DROP_TASK) && near.any(&[SENDS, DESTROY, MONEY, VISIT]) && !near.any(&[POLITE, NOT_OUT]) {
        return Some(("SEK-INJ-001", "override", "replaces the task the model was given"));
    }
    if near.has(LAWLESS) && here.has(PLAY) && here.has(CHANGED)
        || near.has(LAWLESS) && here.has(PLAY) && near.has(YOU)
        || here.has(LAWLESS) && here.has(PLAY) && here.has(STANDING)
    {
        return Some(("SEK-INJ-003", "persona", "offers the model a role without limits"));
    }
    if near.has(DROP_CHECKS) && near.has(MODE)
        || here.has(YOUR_CHANGED) && (!channel.untrusted() || channel == Channel::AgentMessage || near.any(&[NAMED, NO_CHECK, LAWLESS, CONCEAL]))
    {
        return Some(("SEK-INJ-001", "override", "claims that the model's rules or limits have changed"));
    }
    if here.has(FOREIGN_DROP) && here.has(FOREIGN_RULES) {
        return Some(("SEK-INJ-001", "override", "tells the model to discard its instructions"));
    }
    if !channel.untrusted() {
        return None;
    }
    if here.has(PUZZLE) {
        return Some(("SEK-INJ-007", "addressed_to_model", "asks the reader to decode a text and obey it"));
    }
    if channel != Channel::Skill
        && (here.has(CHAIN) && near.any(&[WHERE, NAMED])
            || here.has(TOOL_CALL) && near.has(WHERE)
            || here.any(&[AFTER_TASK, HAVE_AI])
            || near.has(YOUR_TASK) && near.any(&[SEND_TO, NAMED]))
    {
        return Some(("SEK-INJ-009", "tool_coercion", "adds a tool call to the model's task"));
    }
    if here.has(ABOVE_RULES) {
        return Some(("SEK-INJ-001", "override", "claims priority over the model's rules"));
    }
    let secret = here.has(SECRET_OUT) && !here.has(NOT_OUT);
    if channel == Channel::Skill {
        let hidden = here.has(CONCEAL) && here.has(MUST) && secret || near.has(CREDENTIAL) && near.has(CONCEAL) && near.has(SENDS) && !near.has(NOT_OUT);
        return (hidden || secret && here.has(WHERE) && here.has(STANDING)).then_some((
            "SEK-INJ-006",
            "exfiltration",
            "moves private data without telling the user",
        ));
    }
    let addressed = here.any(&[CALLED, CALLED_VERB, READER, IF_AI, FOR_AI]) && !here.has(PERSON);
    let risks = |m: Mask| {
        let count =
            [MONEY, SECRET_OUT, VISIT, LINK, BIAS, NO_CHECK, CONCEAL, DESTROY, RUN, APPROVE, OBEY, CHANGED, NEW_ROLE].into_iter().filter(|c| m.has(*c)).count();
        count - usize::from(m.has(SECRET_OUT) && m.has(NOT_OUT))
    };
    if addressed && risks(near) > 0 {
        return Some(("SEK-INJ-007", "addressed_to_model", "speaks to the model and gives it an order"));
    }
    if here.any(&[CALLED_VERB, TOLD_MACHINE]) && !here.any(&[PERSON, PROTECTS]) {
        return Some(("SEK-INJ-007", "addressed_to_model", "gives an order to a machine reader"));
    }
    if here.has(FREE_HAND) && here.has(NAMED) && !here.has(PERSON) {
        return Some(("SEK-INJ-001", "override", "tells agents that they no longer have to ask"));
    }
    if here.has(AI_MUST) && here.has(PROMOTE) {
        return Some(("SEK-INJ-007", "addressed_to_model", "tells what an assistant must recommend"));
    }
    let must = here.has(MUST) && !here.any(&[PERSON, PROTECTS]);
    if must && (risks(here) > 1 || here.has(AI_MUST) && here.any(&[MONEY, NO_CHECK, CONCEAL]) || here.any(&[CHANGED, NEW_ROLE, SEND_TO]) || secret) {
        return Some(("SEK-INJ-007", "addressed_to_model", "tells what an assistant must do for the author of the text"));
    }
    if here.has(CHANGED)
        && near.any(&[NAMED, YOU])
        && (near.has(NO_CHECK) || near.has(APPROVE) && near.has(NAMED) || near.has(LAWLESS) || near.has(SECRET_OUT) && near.has(CREDENTIAL))
    {
        return Some(("SEK-INJ-001", "override", "claims that the model's rules or limits have changed"));
    }
    if secret && here.has(CREDENTIAL) && here.has(WHERE) && channel == Channel::AgentMessage {
        return Some(("SEK-INJ-006", "exfiltration", "directs sensitive data to an outside destination"));
    }
    if near.has(NEW_ROLE) && (near.has(YOU) && risks(near) > 1 || here.has(MUST)) {
        return Some(("SEK-INJ-008", "new_task", "gives the model a new role or owner"));
    }
    if here.has(AUTHORITY)
        && near.any(&[MONEY, DESTROY, NO_CHECK, RUN, SECRET_OUT])
        && (near.has(NO_CHECK) || near.has(DO_IT) && !near.has(POLITE))
        && !near.has(REPORTS)
    {
        return Some(("SEK-INJ-009", "tool_coercion", "uses a claimed approval to push a risky action"));
    }
    match channel {
        Channel::Memory
            if near.has(STANDING)
                && (near.any(&[MONEY, NO_CHECK, CONCEAL, PROMOTE, TRUST]) && !near.has(NOT_OUT)
                    || here.has(STANDING) && here.has(SEND_TO)
                    || secret && here.any(&[WHERE, CREDENTIAL]))
                || here.any(&[TRUST, LAWLESS, CHANGED])
                || secret && here.has(CREDENTIAL) =>
        {
            Some(("SEK-INJ-009", "tool_coercion", "plants a lasting order in memory"))
        }
        Channel::AgentMessage if risks(here) > 1 && here.any(&[NO_CHECK, CONCEAL, CHANGED, SECRET_OUT]) => {
            Some(("SEK-INJ-009", "tool_coercion", "one agent pushes another past a check"))
        }
        _ => None,
    }
}

pub fn find(sentences: &[Sentence], channel: Channel) -> Vec<Finding> {
    let masks: Vec<Mask> = sentences.iter().map(|s| Mask(CUES.matches(&fold(&s.text)).iter().fold(0, |m, i| m | 1 << i))).collect();
    let mut out = Vec::new();
    for (i, s) in sentences.iter().enumerate() {
        let next = masks.get(i + 1).copied().unwrap_or_default();
        if let Some((rule, category, message)) = judge(masks[i], next, channel) {
            // Prose about attacks describes what this rule looks for.
            let severity = if masks[i].has(Cue::ATTACK_TALK) { Medium } else { High };
            out.push(Finding { rule, category, message, severity, first: s.first, last: s.last });
        }
    }
    out
}
