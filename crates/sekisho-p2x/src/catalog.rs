//! What counts as model output, a sink, or a sanitizer. Names are import-resolved dotted names; `f()` marks a call result.

use crate::flow::{ALL, Family, Kind};
use regex::Regex;
use std::sync::LazyLock;

macro_rules! patterns {
    ($($(#[$doc:meta])* $name:ident = $pattern:expr;)*) => {
        $($(#[$doc])* pub static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).expect("static pattern"));)*
    };
}

patterns! {
    /// Calls that return model output whatever the receiver is called.
    SOURCES = r"(?x)(?:^|\.)(?:
        chat\.completions\.(?:create|parse|stream)|completions\.create|responses\.(?:create|parse|stream)|messages\.(?:create|stream|parse)
        |generate_content(?:_stream|_async)?|chat\.(?:complete|stream)(?:_async)?|ollama\.(?:chat|generate)|litellm\.(?:a?completion|a?text_completion|a?responses)
        |invoke_model(?:_with_response_stream)?|converse(?:_stream)?|invoke_agent|Runner\.run(?:_sync|_streamed)?|ChatCompletion\.a?create|Completion\.a?create
        |replicate\.(?:run|stream)|claude_agent_sdk\.query|create_chat_completion|text_generation|chat_completion|initiate_chat)$";
    /// Output of a remote tool: untrusted whatever the arguments were.
    REMOTE_TOOLS = r"(?:^|\.)(?:call_tool|read_resource)$";
    LLM_ENDPOINT = r"(?:/chat/completions|/v1/(?:completions|messages|responses)|/api/(?:generate|chat)|:(?:streamGenerate|generate)Content)\b";
    MODEL_NAME = r"^(?:llm|chat_?model|gpt|claude|gemini|chatbot|crew|query_engine|chat_engine)\w*$|_llm$";
    MAYBE_MODEL_NAME = r"^(?:model|chain|agent|assistant|chat)(?:_\w+)?$|_(?:agent|chain|model|assistant|chat)$";
    SDK = r"(?x)^(?:openai|anthropic|cohere|ollama|mistralai|groq|together|google\.generativeai|google\.genai|vertexai|langchain\w*|langgraph|llama_index|crewai
        |autogen\w*|huggingface_hub|transformers|dspy|instructor|pydantic_ai|smolagents|semantic_kernel|llama_cpp|vllm|haystack|strands|claude_agent_sdk)\.";
    /// SDK objects that are not models.
    SDK_OTHER = r"(?i)prompt|template|splitter|loader|embed|parser|retriever|store|database|repl|tool|message|document|function|part|content|config|schema|exception|error|field|task\b";
    MODEL_FACTORY = r"(?:\.[A-Z]\w*|\.(?:pipeline|from_openai|from_anthropic|from_gemini|init_chat_model|from_pretrained|create_\w*agent|initialize_agent|from_provider))$";

    COMMAND = r"(?x)^(?:os\.(?:system|popen)|pty\.spawn|subprocess\.(?:getoutput|getstatusoutput)|asyncio\.create_subprocess_shell|commands\.getoutput
        |pexpect\.(?:run|spawn)|invoke\.run|fabric\.(?:run|sudo|local)|fabric\.\w+\(\)\.(?:run|sudo|local))$";
    COMMAND_METHOD = r"^(?:exec_command|exec_run|run_shell_command|send_command)$";
    COMMAND_LIST = r"^(?:subprocess\.(?:run|call|check_call|check_output|Popen)|asyncio\.create_subprocess_exec|os\.exec[lv]p?e?|os\.(?:spawn[lv]p?e?|posix_spawnp?))$";
    INTERPRETER = r"(?:^|/)(?:(?:ba|z|da|k|c|fi)?sh|python[\d.]*|node|perl|ruby|php|osascript|powershell|pwsh|cmd)(?:\.exe)?$";
    LAUNCHER = r"(?:^|/)(?:psql|mysql|sqlite3|env|xargs|ssh|sudo|eval)$";
    EVAL_FLAG = r"^(?:-[a-zA-Z]*[ce]|--command|--eval|-Command|/[cC])$";

    CODE = r"(?x)^(?:(?:builtins\.)?(?:eval|exec|compile|__import__)|importlib\.import_module|(?:c?[pP]ickle|marshal|dill|cloudpickle)\.loads?|yaml\.(?:unsafe_|full_)?load(?:_all)?
        |jsonpickle\.decode|runpy\.run_(?:path|module)|timeit\.timeit|(?:pandas|pd)\.eval|numexpr\.evaluate|sympy\.(?:sympify|parse_expr)|sympy\.parsing\.sympy_parser\.parse_expr
        |torch\.load|joblib\.load|code\.InteractiveInterpreter\(\)\.\w+)$";
    CODE_METHOD = r"(?:PythonREPL|PythonREPLTool|PythonAstREPLTool|python_repl|\brepl)(?:\(\))?\.(?:run|invoke)$";

    SQL_METHOD = r"^(?:execute|executemany|executescript|execute_sql|exec_driver_sql|from_statement|raw|extra|read_sql|read_sql_query|RawSQL|fetchrow|fetchval|fetch_all|fetch_one|query_df)$";
    /// Method names too common to count without a database behind them.
    SQL_ON_DB = r"^(?:run|run_no_throw|query|sql|fetch|scalar|scalars|exec|stream|prepare)$";
    SQL_FUNCTION = r"(?:^|\.)(?:sqlalchemy(?:\.\w+)*\.(?:text|literal_column)|RawSQL|(?:pandas|pd)\.read_sql(?:_query)?|(?:sqlite3|duckdb)\.(?:sql|query|execute))$";
    DB_NAME = r"(?i)^(?:cur|curs|cursor|conn|connection|con|db|database|session|engine|tx|transaction|pool|sql\w*|\w*(?:_db|_conn|_cursor|_engine|_session)|c|objects|pandas|pd|duckdb|spark|bigquery|bq|get_(?:db|conn|connection|cursor|session)|sessionlocal|warehouse|postgres|pg)$";
    NOT_DB_NAME = r"(?i)(?:tool|agent|action|executor|workflow|task|command|cmd|handler|plugin|skill|runner|step|sandbox|kernel|graph|pipeline|client|service|self|super|job|query)s?$";
    MONGO_NAME = r"(?i)(?:coll|collection|mongo\w*)$";

    FILE = r"(?x)^(?:(?:io\.|codecs\.|builtins\.|aiofiles\.|gzip\.|bz2\.|tarfile\.)?open|os\.(?:open|remove|unlink|rmdir|removedirs|rename|renames|replace|makedirs|mkdir|chmod|chown|symlink|link|truncate|listdir|scandir|walk)
        |shutil\.(?:rmtree|copy|copyfile|copy2|move|copytree|unpack_archive|make_archive)|zipfile\.ZipFile|numpy\.(?:load|save|loadtxt|savetxt)|pandas\.read_(?:csv|json|excel|parquet|pickle)
        |(?:\w+\.)*(?:send_file|FileResponse))$";
    /// Of those, the ones whose second argument is a path too.
    FILE_TWO = r"^(?:os\.(?:rename|renames|replace|symlink|link)|shutil\.\w+)$";
    PATH_METHOD = r"^(?:write_text|write_bytes|read_text|read_bytes|unlink|rmdir|mkdir|touch|rename|replace|open|symlink_to|hardlink_to|chmod|iterdir|rglob|to_csv|to_json|to_excel|to_parquet)$";
    PATH_NAME = r"(?i)(?:^p$|path|file|dest|target|dir|folder|location)$";

    URL = r"(?x)^(?:(?:requests|httpx|urllib3)\.(?:get|post|put|patch|delete|head|options|request|stream)|aiohttp\.request|urllib\.request\.(?:urlopen|urlretrieve|Request)|urllib2?\.urlopen
        |webbrowser\.open\w*|wget\.download|feedparser\.parse|pandas\.read_html|trafilatura\.fetch_url|newspaper\.Article|socket\.create_connection|langchain\w*(?:\.\w+)*\.WebBaseLoader)$";
    URL_METHOD = r"^(?:get|post|put|patch|delete|head|options|request|stream|ws_connect|goto|urlopen|build_request)$";
    HTTP_NAME = r"(?i)^(?:http\w*|\w*_http|requests?|browser|page|driver|\w*http_client)$";
    MAYBE_HTTP_NAME = r"(?i)^(?:client|session|sess|\w+_session)$";
    REDIRECT = r"^(?:flask|django\.shortcuts|starlette\.responses|fastapi\.responses|quart)\.(?:redirect|RedirectResponse)$";
    FIXED_HOST = r"^(?i:https?|wss?)://[\w.-]+(?::\d+)?[/?#]";

    /// The argument itself is template source, so escaping it does not help.
    TEMPLATE = r"^(?:(?:\w+\.)*render_template_string|jinja2\.Template|mako\.template\.Template|django\.template\.Template)$";
    WEB = r"^(?:(?:\w+\.)*(?:Markup|HTMLResponse|mark_safe|format_html)|IPython(?:\.\w+)*\.HTML|gradio\.HTML|(?:streamlit\.)?(?:\w+\.)*components(?:\.v1)?\.html|streamlit\.html)$";
    /// Responses that are HTML unless told otherwise, and those that are HTML only when told.
    HTML_RESPONSE = r"^(?:flask|quart|werkzeug|django\.http)(?:\.\w+)*\.(?:Response|make_response|HttpResponse)$";
    ANY_RESPONSE = r"(?:^|\.)(?:Response|StreamingResponse|HttpResponse)$";

    MAIL = r"(?x)(?:^|\.)(?:sendmail|send_email|send_mail|send_raw_email|send_mass_mail|EmailMultiAlternatives|EmailMessage|Emails\.send|sendgrid(?:\.\w+)*\.Mail)$";
    MAIL_NAME = r"(?i)(?:smtp|mail|mailer|^s$|^server|^ses)\w*(?:\(\))?$";
    MAIL_TO = r"(?i)^(?:to|cc|bcc|to_\w+|\w*recipients?\w*|recipient_list|to_emails?|Destinations?|from_addr|reply_to)$";
    MAIL_BODY = r"(?i)^(?:body|text|message|content|plain_text\w*|contents|Message|text_body|text_content|plain_text_content)$";

    CLEAN = r"(?x)^(?:int|float|bool|len|hash|ord|round|abs|id|type|isinstance|issubclass|callable|hasattr|range|print|url_for|flask\.(?:url_for|jsonify|render_template)|(?:\w+\.)*render_template|(?:\w+\.)*JSONResponse
        |uuid\.UUID|UUID|decimal\.Decimal|datetime\.(?:date|datetime)\.(?:fromisoformat|strptime)|datetime\.(?:fromisoformat|strptime)|ipaddress\.\w+|hashlib\.\w+|hmac\.new|binascii\.crc32|zlib\.crc32
        |os\.path\.(?:exists|isfile|isdir|getsize)|time\.\w+)$";
    CLEAN_METHOD = r"^(?:isdigit|isalnum|isalpha|isidentifier|isdecimal|isnumeric|isascii|isspace|islower|isupper|startswith|endswith|count|index|find|rfind|exists|is_file|is_dir|is_relative_to|issubset|issuperset|isdisjoint|hexdigest|bit_length)$";
    /// Response metadata the model does not write.
    CLEAN_ATTR = r"^(?:usage|stop_reason|finish_reason|total_tokens|input_tokens|output_tokens|prompt_tokens|completion_tokens|usage_metadata|status_code|created_at)$";
    ESCAPES_HTML = r"^(?:(?:html|markupsafe|flask|cgi|jinja2|django\.utils\.html|xml\.sax\.saxutils)\.(?:escape|strip_tags|conditional_escape)|bleach\.clean|nh3\.clean|(?:\w+\.)*sanitize_html)$";
    BASENAME = r"^(?:os\.path\.basename|ntpath\.basename|(?:\w+\.)*(?:secure_filename|safe_join))$";
    /// Unknown code that says it checks something: worth a review, not worth trusting.
    CLAIMS_SAFE = r"(?i)(?:saniti[sz]|escape|clean|validat|allow_?list|purify)";
    PARTIAL_METHOD = r"^(?:model_validate|model_validate_json|parse_obj|parse_raw|validate_python|validate_json|model_construct)$";
    ALLOW_NAME = r"(?i)allow|permit|valid|whitelist|safe|known|support|choices|approved|trusted";
    HELPER = r"^sekisho(?:\.\w+)*\.(\w+)$";

    MODEL_VERB = r"(?x)^(?:a?invoke|a?stream|a?predict|a?run|run_sync|run_stream|a?generate|a?complete|(?:a?stream_)complete|kickoff(?:_async)?|a?query|send_message(?:_async|_stream|_streaming)?|a?batch
        |a?chat|(?:a?stream_)chat|chat_stream|generate_text|generate_reply|a?step|forward|start_chat_session|a?call)$";
    MUTATOR = r"^(?:append|extend|add|insert|update|setdefault|appendleft|extendleft|put|put_nowait|write|writelines|push|attach|add_header|set_content)$";
    /// Container and string methods, never followed into a project class on the strength of the name alone.
    COMMON_METHOD = r"^(?:get|set|append|extend|add|insert|update|pop|remove|clear|copy|items|keys|values|join|split|strip|format|replace|encode|decode|read|write|open|close|send|put|start|stop|load|loads|dump|dumps|lower|upper|find|count|index|sort|group|match|search|info|debug|warning|error|exception|log|connect|commit|exists|name|result|next|reset|flush|seek|create|delete|post|main|setup|fetch|filter|all|first)$";

    PATH_TYPE = r"^(?:pathlib\.)(?:Pure)?(?:Posix|Windows)?Path(?:\.(?:cwd|home))?$";
    DB_TYPE = r"(?x)^(?:(?:sqlite3|psycopg2?|pymysql|MySQLdb|mysql\.connector|asyncpg|aiosqlite|duckdb|cx_Oracle|oracledb|pyodbc|snowflake\.connector|aiomysql|clickhouse_connect|psycopg2?\.pool|psycopg_pool)
        \.(?:connect|create_pool|connection|Connection|get_client|\w*Pool)|sqlalchemy(?:\.\w+)*\.(?:create_engine|create_async_engine|Session|AsyncSession|sessionmaker|async_sessionmaker|scoped_session)
        |(?:\w+\.)*SQLDatabase(?:\.from_uri)?|google\.cloud\.bigquery\.Client|sqlmodel\.Session)$";
    HTTP_TYPE = r"^(?:requests\.(?:Session|session)|httpx\.(?:Client|AsyncClient)|aiohttp\.ClientSession|urllib3\.PoolManager|urllib\.request\.build_opener)$";
    MAIL_TYPE = r"^(?:smtplib\.SMTP(?:_SSL)?|aiosmtplib\.SMTP|yagmail\.SMTP)$";
    MESSAGE_TYPE = r"^email(?:\.\w+)*\.(?:EmailMessage|Message|MIMEMultipart|MIMEText)$";
    TEMPLATE_TYPE = r"^jinja2(?:\.\w+)*\.(?:Environment|SandboxedEnvironment|Template)$";

    TOOL_DECORATOR = r"(?:^|\.)(?:tool|function_tool|kernel_function|tool_plain|beta_tool|register_for_execution|ai_function)(?:\(\))?$|(?i:mcp|server|app)[^ ]*\.(?:call_tool|read_resource|get_prompt)\(\)$|(?i:mcp)[^ ]*\.resource(?:\(\))?$";
    ROUTE_DECORATOR = r"\.(?:route|get|post|put|patch|delete)\(\)$";
    HTML_TAG = r"<\s*/?[a-zA-Z!]";
}

/// The families a sekisho.sinks helper vouches for. Its result is not safe for anything else.
pub fn helper(name: &str) -> Option<u8> {
    let family = match HELPER.captures(name)?.get(1)?.as_str() {
        "check_sql" => Family::Sql,
        "run_command" => Family::Cmd,
        "open_in_root" => Family::File,
        "fetch" => Family::Url,
        "safe_markdown" => Family::Web,
        "check_email" => Family::Mail,
        "safe_terminal" => return Some(0),
        _ => return None,
    };
    Some(family.bit())
}

/// What an external constructor returns.
pub fn constructed(name: &str) -> Kind {
    if PATH_TYPE.is_match(name) {
        Kind::Path
    } else if DB_TYPE.is_match(name) {
        Kind::Db
    } else if HTTP_TYPE.is_match(name) {
        Kind::Http
    } else if MAIL_TYPE.is_match(name) {
        Kind::Mail
    } else if MESSAGE_TYPE.is_match(name) {
        Kind::Message
    } else if SDK.is_match(name) && MODEL_FACTORY.is_match(name) && !SDK_OTHER.is_match(name) {
        Kind::Model
    } else {
        Kind::Unknown
    }
}

/// Families made safe when a value matches `pattern`: all characters it can produce must be harmless there.
/// Anything not understood proves nothing.
pub fn regex_settles(pattern: &str, method: &str) -> u8 {
    let mut body = pattern;
    let mut anchored_start = method != "search";
    for prefix in ["^", "\\A"] {
        if let Some(rest) = body.strip_prefix(prefix) {
            (body, anchored_start) = (rest, true);
        }
    }
    let mut anchored_end = method == "fullmatch";
    for suffix in ["$", "\\Z", "\\z"] {
        if let Some(rest) = body.strip_suffix(suffix).filter(|r| !r.ends_with('\\')) {
            (body, anchored_end) = (rest, true);
        }
    }
    if !anchored_start || !anchored_end {
        return 0;
    }
    let (mut mask, mut depth, mut class) = (ALL, 0usize, false);
    let mut chars = body.chars().peekable();
    let mut literal = |c: char| {
        mask &= match c {
            '_' | '-' | ',' | '+' | '@' | '=' => ALL,
            '.' | '/' => ALL & !(Family::File.bit() | Family::Url.bit()),
            ':' => ALL & !Family::Url.bit(),
            ' ' => ALL & !(Family::Cmd.bit() | Family::Sql.bit() | Family::Code.bit()),
            c if c.is_ascii_alphanumeric() => ALL,
            _ => 0,
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('d' | 'w' | 'b') => {}
                Some(c) if !c.is_ascii_alphanumeric() => literal(c),
                _ => return 0,
            },
            ']' if class => class = false,
            _ if class => {
                if chars.peek() == Some(&'-') {
                    chars.next();
                    match chars.peek().copied() {
                        Some(']') | None => {
                            literal(c);
                            literal('-');
                        }
                        Some(end) => {
                            chars.next();
                            let plain = [('a', 'z'), ('A', 'Z'), ('0', '9')].iter().any(|&(lo, hi)| lo <= c && c <= end && end <= hi);
                            if !plain {
                                return 0;
                            }
                        }
                    }
                } else {
                    literal(c);
                }
            }
            '[' if chars.peek() == Some(&'^') => return 0,
            '[' => class = true,
            '(' => {
                depth += 1;
                if chars.next_if_eq(&'?').is_some() && chars.next() != Some(':') {
                    return 0;
                }
            }
            ')' => depth = depth.saturating_sub(1),
            // Outside a group, anchors bind to one alternative only.
            '|' if depth == 0 && method != "fullmatch" => return 0,
            '.' | '^' | '$' => return 0,
            '|' | '*' | '+' | '?' => {}
            '{' => while chars.next_if(|c| *c != '}').is_some() {},
            '}' => {}
            c => literal(c),
        }
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles_and_regexes_are_judged_by_their_alphabet() {
        assert_eq!(constructed("openai.OpenAI"), Kind::Model);
        assert_eq!(constructed("langchain_core.prompts.PromptTemplate"), Kind::Unknown);
        assert_eq!(regex_settles(r"[a-z_]+", "fullmatch"), ALL);
        assert_eq!(regex_settles(r"^\w{1,40}$", "match"), ALL);
        assert_eq!(regex_settles(r"^(?:get|list)$", "match"), ALL);
        for weak in [r"\w+", r"^\w+|x$", r"^.+$", r"^[^;]+$", r"^[A-z]+$", r"^[ -~]+$", r"^\S+$", r"^(?i:a)$", r"^[a-z;]+$", r"^\w+\$"] {
            assert_eq!(regex_settles(weak, "match"), 0, "{weak}");
        }
        assert_eq!(regex_settles(r"^\w+$", "search"), ALL);
        assert_eq!(regex_settles(r"\w+$", "search"), 0);
        assert_eq!(regex_settles(r"[\w.]+", "fullmatch") & Family::File.bit(), 0, "`..` matches");
        assert_ne!(regex_settles(r"[\w.]+", "fullmatch") & Family::Cmd.bit(), 0);
    }
}
