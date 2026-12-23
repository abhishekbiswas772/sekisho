//! What counts as model output, a sink, or a sanitizer. A name begins with the package it was imported from; `f()` marks a call result.

use regex::Regex;
use std::sync::LazyLock;

macro_rules! patterns {
    ($($(#[$doc:meta])* $name:ident = $pattern:expr;)*) => {
        $($(#[$doc])* pub static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).expect("static pattern"));)*

        #[cfg(test)]
        fn force() {
            $(LazyLock::force(&$name);)*
        }
    };
}

patterns! {
    /// A text that has none of these names no source. An escape could spell any of them.
    RELEVANT = r"(?i)openai|anthropic|genai|generative-ai|langchain|llamaindex|mistral|cohere|groq|ollama|replicate|bedrock|huggingface|together|mastra|modelcontextprotocol|ai-sdk|generatetext|streamtext|\bai\b|\bllm|chat/completions|generatecontent|completions|\\[ux]|\.invoke\b";
    /// A path in an import, `require` or `export from`.
    RELATIVE = r#"(?:\bfrom|\bimport|\brequire)\s*\(?\s*["'`](\.{1,2}/[^"'`\n]{1,500})["'`]"#;
    BUNDLE = r"webpackBootstrap|__webpack_require__|\b__commonJS\b|//#region node_modules|// node_modules/|@license|sourceMappingURL";

    SDK = r"(?x)^(?:openai|@openai/|@azure/openai|@anthropic-ai/|@google/gen|@google-cloud/vertexai|ai$|ai[./]|@ai-sdk/|@?langchain|llamaindex|@llamaindex/|@mistralai/|cohere-ai|groq-sdk|together-ai
        |ollama|replicate|@huggingface/|@aws-sdk/client-bedrock|@mastra/|@modelcontextprotocol/)";
    /// Calls on an SDK object that return model output.
    SOURCE = r"(?x)(?:^|\.)(?:completions\.(?:create|parse|stream|runTools|runFunctions)|responses\.(?:create|parse|stream)|messages\.(?:create|parse|stream|toolRunner)
        |generateContent(?:Stream)?|sendMessage(?:Stream)?|chat\.(?:complete|stream|send)|chat(?:Stream)?|messages\.list|threads\.runs\.\w+
        |textGeneration(?:Stream)?|chatCompletion(?:Stream)?|replicate(?:\(\))?\.(?:run|stream)|ollama(?:\(\))?\.(?:chat|generate)|bedrock\S*\.send|query)$";
    /// Functions of the `ai` package and its React hooks.
    AI_SOURCE = r"^(?:ai|@ai-sdk/\w+|ai/\w+)\.(?:generateText|streamText|generateObject|streamObject|experimental_\w+|useChat|useCompletion|useObject|useAssistant)$";
    AGENT_SOURCE = r"^(?:@openai/agents[^()]*\.run|@mastra/.*\(\)\.(?:generate|stream)|ai\.\w*Agent\(\)\.(?:generate|stream)|llamaindex.*\(\)\.(?:query|chat|run|complete))$";
    LANGCHAIN = r"^@?langchain.*\)\.(?:invoke|stream|batch|call|predict|run|generate|streamEvents|streamLog|predictMessages|apply)$";
    /// LangChain objects that are not models.
    NOT_MODEL = r"(?i)^[^(]*(?:prompt|template|splitter|loader|embed|parser|retriever|store|database|tool|message|document|cache|callback|serpapi)";
    /// The same calls when nobody knows what the receiver is. The first group is sure enough.
    LOOSE_SOURCE = r"(?:^\??|\.)(?:(chat\.completions\.(?:create|parse|stream|runTools)|models\.generateContent(?:Stream)?|generateContent(?:Stream)?)|messages\.(?:create|stream)|responses\.(?:create|parse|stream))$";
    LOOSE_MODEL = r"(?i)(?:^\??|\.)(?:\w*llm|chat_?model|model|chain)\.(?:invoke|stream|call|predict|generate)$";
    LLM_ENDPOINT = r"(?:/chat/completions|/v1/(?:completions|messages|responses)|/api/(?:generate|chat)|:(?:streamGenerate|generate)Content)\b";
    /// Functions that make a tool: the model writes the arguments of its handler.
    TOOL = r"(?x)^(?:ai\.(?:tool|dynamicTool)|@?langchain[^()]*\.(?:tool|DynamicTool|DynamicStructuredTool)|@openai/agents[^()]*\.tool|openai/[^()]*\.(?:zodFunction|zodResponsesFunction)
        |@modelcontextprotocol/[^()]*\.\w*Server\(\)\.(?:tool|registerTool|setRequestHandler)|@anthropic-ai/[^()]*\.(?:tool|betaTool|betaZodTool)|@mastra/[^()]*\.createTool|llamaindex[^()]*\.tool|@llamaindex/[^()]*\.tool)$";
    LOOSE_TOOL = r"(?i)(?:^\??|\.)(?:\w*server|mcp)\.(?:tool|registerTool)$";
    HANDLER = r"^(?:execute|func|function|handler|run|callback|on[A-Z]\w*)$";
    /// Response metadata the model does not write.
    CLEAN_ATTR = r"^(?:usage|stop_reason|finish_reason|finishReason|stopReason|totalUsage|total_tokens|prompt_tokens|completion_tokens|usageMetadata|length|size|created|toolCallId|tool_call_id|tool_use_id|isLoading|status|setMessages|setInput|handleSubmit|handleInputChange)$";

    COMMAND = r"^(?:child_process\.(?:exec|execSync)|execa\.(?:execaCommand|execaCommandSync|command|commandSync)|shelljs\.exec|ssh2\S*\(\)\.exec|Deno\.run)$";
    COMMAND_LIST = r"^(?:child_process\.(?:spawn|spawnSync|execFile|execFileSync|fork)|cross-spawn(?:\.(?:sync|spawn))?|execa(?:\.(?:execa|execaSync|sync|node))?|node-pty\.spawn|Bun\.spawn(?:Sync)?|Deno\.Command)$";
    CODE = r"^(?:eval|Function|vm\.(?:runIn\w*Context|Script|compileFunction|SourceTextModule)|vm2?\.\w*VM\(\)\.run|import|require|module\._load|eval5?\.\w+)$";
    TIMER = r"^(?:setTimeout|setInterval|setImmediate)$";

    DB = r"^(?:pg|pg-pool|pg-promise|mysql2?|better-sqlite3|sqlite3?|knex|sequelize|typeorm|@prisma/client|postgres|drizzle-orm|@vercel/postgres|@neondatabase/serverless|mssql|oracledb|@libsql/client|bun:sqlite|sqlite|duckdb|@duckdb/node-api|@clickhouse/client|slonik|@planetscale/database|@electric-sql/pglite)\b";
    SQL_METHOD = r"^(?:query|execute|exec|raw|prepare|run|all|get|each|unsafe|any|one|none|many|manyOrNone|oneOrNone|multi|result|batch|literal|command|insert)$";
    /// These take SQL text whatever they are called on.
    SQL_RAW = r"^(?:\w+Raw|\$(?:queryRaw|executeRaw)Unsafe)$";
    SQL_FRAGMENT = r"(?:^\??|\.)(?:sql|Prisma|knex|sequelize|Sequelize)\.(?:raw|unsafe|literal)$";
    LOOSE_SQL = r"^(?:query|execute|raw|prepare|unsafe)$";
    LOOSE_SQL_ON_DB = r"^(?:run|all|get|exec|each|any|one|none|many)$";
    DB_NAME = r"(?i)^(?:db|database|conn|connection|pool|knex|sequelize|prisma|sql|pg|mysql|sqlite|postgres|tx|trx|transaction|client|datasource|entitymanager|\w*(?:db|pool|conn|connection|repository|datasource))$";
    SURE_DB_NAME = r"(?i)^(?:db|database|sqlite|conn|connection|\w+db)$";

    FILE = r"(?x)^(?:Bun\.(?:write|file)|Deno\.(?:writeTextFile|writeFile|readTextFile|readFile|remove|mkdir|open|create)(?:Sync)?)$|^(?:fs(?:/promises|\.promises)?|fs-extra|graceful-fs)\.(?:writeFile|readFile|appendFile|unlink|rm|rmdir|mkdir|mkdtemp|open|opendir|readdir|truncate|chmod|chown|createWriteStream|createReadStream|rename|copyFile|cp|copy|move
        |symlink|link|outputFile|outputJson|writeJson|writeJSON|readJson|readJSON|ensureDir|ensureFile|remove|emptyDir)(?:Sync)?$";
    FILE_TWO = r"\.(?:rename|copyFile|cp|copy|move|symlink|link)(?:Sync)?$";

    URL = r"(?x)^(?:fetch|(?:node-fetch|cross-fetch|isomorphic-fetch)(?:\.fetch)?|undici\.(?:fetch|request|stream)|axios(?:\.create\(\))?(?:\.(?:get|post|put|patch|delete|head|options|request))?
        |(?:got|ky|needle|superagent|request|request-promise)(?:\.(?:get|post|put|patch|delete|head|del|stream))?|https?\.(?:get|request)|WebSocket|ws(?:\.WebSocket)?|EventSource|importScripts|open(?:\.default)?|location\.(?:assign|replace))$";
    BROWSER_GOTO = r"^(?:(?:puppeteer|playwright)\S*|\?(?:\S*\.)?(?:page|tab|frame))\.goto$";
    REDIRECT = r"^(?:\?(?:\S*\.)?(?:res|reply|response|ctx|c)\.redirect|next/navigation\.(?:redirect|permanentRedirect)|next/server\.NextResponse\.redirect|Response\.redirect)$";
    FIXED_HOST = r"^(?i:(?:https?|wss?):)?//[\w.-]+(?::\d+)?[/?#]";

    HTML_PROPERTY = r"^(?:innerHTML|outerHTML|srcdoc)$";
    /// The second argument of insertAdjacentHTML, the first of the others.
    HTML_METHOD = r"(?:^document\.write(?:ln)?|\.(?:insertAdjacentHTML|createContextualFragment|setHTMLUnsafe|bypassSecurityTrustHtml))$";
    JQUERY = r"^(?:\$|jQuery|jquery)\(\)(?:\..*)?\.(?:html|append|prepend|after|before|replaceWith)$";
    HTML_RESPONSE = r"^(?:\?(?:\S*\.)?(?:res|reply|response)\.(?:send|end|write)|\?(?:\S*\.)?c(?:tx)?\.html|Response|next/server\.NextResponse)$";
    HTML_TAG = r"<\s*/?[a-zA-Z!]";

    CLEAN = r"^(?:Number(?:\.\w+)?|parseInt|parseFloat|Boolean|BigInt|Math\.\w+|Date(?:\.\w+)?|isNaN|isFinite|Array\.isArray|Object\.(?:is|hasOwn)|console\.\w+|crypto\.\w+.*|performance\.\w+|path\.extname|clearTimeout|clearInterval)$";
    CLEAN_METHOD = r"^(?:includes|indexOf|lastIndexOf|search|test|has|startsWith|endsWith|charCodeAt|codePointAt|localeCompare|every|some|findIndex|getTime|toFixed|digest|hasOwnProperty|isArray)$";
    ESCAPES_HTML = r"^(?:(?:isomorphic-)?dompurify\S*\.sanitize|DOMPurify\.sanitize|sanitize-html|xss(?:\.\w+)?|he\.(?:encode|escape)|html-entities\S*\.encode|entities\.(?:encode\w*|escape\w*)|escape-html|lodash(?:/escape|\.escape)|_\.escape|validator\S*\.escape|escape-goat\.htmlEscape|rehype-sanitize\S*)$";
    ESCAPES_SQL = r"^(?:mysql2?(?:\.\w+\(\))?\.(?:escape|escapeId|format)|sqlstring\.(?:escape|escapeId|format)|pg-format(?:\.(?:literal|ident))?|pg\S*\.(?:escapeLiteral|escapeIdentifier))$";
    ESCAPES_SHELL = r"^(?:shell-quote\.quote|shell-escape|shescape\S*\.(?:quote|escape)\w*)$";
    BASENAME = r"^path\.(?:win32\.|posix\.)?basename$";
    ENCODES = r"^encodeURIComponent$";
    /// The result has no `..` left in the middle, so its beginning says where it leads.
    RESOLVES = r"^(?:path\.(?:win32\.|posix\.)?(?:resolve|join|normalize)|fs(?:/promises|\.promises)?\.realpath(?:Sync)?)$";
    /// Unknown code that says it checks something: worth a review, not worth trusting.
    CLAIMS_SAFE = r"(?i)(?:saniti[sz]|escape|validat|assert|allow_?list|purify|is_?(?:safe|allowed|valid|permitted))";
    ALLOW_NAME = r"(?i)allow|permit|valid|whitelist|safe|known|support|choices|approved|trusted";
    /// Schema types whose values cannot carry an attack.
    SAFE_SCHEMA = r"\.(?:enum|nativeEnum|number|int|boolean|bool|literal|bigint|date|uuid|cuid2?|ulid)\(\)";
    ASSERT = r"^(?:assert(?:/strict)?(?:\.(?:ok|assert|strict|default))?|node:assert|tiny-invariant|invariant)$|^\?invariant$";
    /// Tags whose result is still text made from the parts.
    TEXT_TAG = r"^(?:String\.raw|(?:ts-)?dedent|outdent|common-tags\.\w+)$";
    /// Members of an array, map or form that take in their arguments.
    CONTAINER = r"^(?:Map|Set|Array|URLSearchParams|FormData|Headers)\(\)$";
    MUTATOR = r"^(?:push|unshift|add|set|append|splice|fill)$";
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_pattern_compiles() {
        super::force();
    }
}
