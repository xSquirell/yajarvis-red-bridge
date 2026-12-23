use http::{HeaderName, HeaderValue};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr, str::FromStr};

// Do not derive Debug: the UUID, proxy auth and URL query may contain credentials.
pub(crate) struct ProxyAuth {
    pub user: String,
    pub pass: String,
}

pub(crate) enum Upstream {
    Vless,
    Socks5 { auth: Option<ProxyAuth> },
    Http { auth: Option<ProxyAuth> },
}

pub(crate) struct Config {
    pub upstream: Upstream,
    pub host: String,
    pub port: u16,
    pub uuid: [u8; 16],
    pub tls: bool,
    pub insecure: bool,
    pub server_name: String,
    pub grpc: Option<http::Uri>,
    pub websocket: bool,
    pub xhttp: Option<XhttpConfig>,
    pub ws_host: String,
    pub ws_path: String,
    pub name: String,
    pub reality: Option<Reality>,
    pub vision: bool,
    pub flow: String,
    pub fingerprint: Fingerprint,
}

#[derive(Clone)]
pub(crate) struct XhttpConfig {
    pub authority: String,
    pub path: String,
    pub query: String,
    pub stream_one: bool,
    pub extra: XhttpExtra,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum XhttpPaddingPlacement {
    QueryInHeader,
    Query,
    Header,
    Cookie,
}

#[derive(Clone)]
pub(crate) struct XhttpExtra {
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub padding_bytes: (usize, usize),
    pub padding_obfs_mode: bool,
    pub padding_key: String,
    pub padding_header: HeaderName,
    pub padding_placement: XhttpPaddingPlacement,
    pub no_grpc_header: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fingerprint {
    Rustls,
    Chrome133,
    Firefox148,
}

impl Fingerprint {
    fn name(self) -> &'static str {
        match self {
            Self::Rustls => "rustls",
            Self::Chrome133 => "chrome133",
            Self::Firefox148 => "firefox148",
        }
    }
}

impl Default for XhttpExtra {
    fn default() -> Self {
        Self {
            headers: Vec::new(),
            padding_bytes: (100, 1000),
            padding_obfs_mode: false,
            padding_key: "x_padding".into(),
            padding_header: HeaderName::from_static("x-padding"),
            padding_placement: XhttpPaddingPlacement::QueryInHeader,
            no_grpc_header: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XhttpExtraErrorCategory {
    UnknownField,
    Shape,
    Header,
    Padding,
    Reuse,
    Advisory,
    Placement,
    RequestFraming,
}

impl XhttpExtraErrorCategory {
    fn code(self) -> &'static str {
        match self {
            Self::UnknownField => "unknown-field",
            Self::Shape => "shape",
            Self::Header => "header",
            Self::Padding => "padding",
            Self::Reuse => "reuse",
            Self::Advisory => "advisory",
            Self::Placement => "placement",
            Self::RequestFraming => "request-framing",
        }
    }
}

type XhttpExtraResult<T> = Result<T, XhttpExtraErrorCategory>;

fn xhttp_extra_error(category: XhttpExtraErrorCategory) -> String {
    format!(
        "Неверные дополнительные параметры XHTTP ({})",
        category.code()
    )
}

fn normalized_extra_name(name: &str) -> String {
    if !name.is_ascii()
        || name
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'-'))
    {
        return name.to_ascii_lowercase();
    }
    name.bytes()
        .filter(|byte| byte.is_ascii_alphanumeric())
        .map(|byte| byte.to_ascii_lowercase() as char)
        .collect()
}

fn canonical_extra_key(name: &str) -> Option<&'static str> {
    match normalized_extra_name(name).as_str() {
        "headers" => Some("headers"),
        "xpaddingbytes" => Some("xpaddingbytes"),
        "nogrpcheader" => Some("nogrpcheader"),
        "nosseheader" => Some("nosseheader"),
        "scmaxeachpostbytes" => Some("scmaxeachpostbytes"),
        "scminpostsintervalms" => Some("scminpostsintervalms"),
        "scmaxbufferedposts" => Some("scmaxbufferedposts"),
        "scstreamupserversecs" => Some("scstreamupserversecs"),
        "xmux" => Some("xmux"),
        "downloadsettings" => Some("downloadsettings"),
        "xpaddingobfsmode" => Some("xpaddingobfsmode"),
        "xpaddingkey" => Some("xpaddingkey"),
        "xpaddingheader" => Some("xpaddingheader"),
        "xpaddingplacement" => Some("xpaddingplacement"),
        "xpaddingmethod" => Some("xpaddingmethod"),
        "uplinkhttpmethod" => Some("uplinkhttpmethod"),
        "sessionplacement" | "sessionidplacement" => Some("sessionplacement"),
        "sessionkey" | "sessionidkey" => Some("sessionkey"),
        "sessionidtable" => Some("sessionidtable"),
        "sessionidlength" => Some("sessionidlength"),
        "seqplacement" | "sequenceplacement" => Some("seqplacement"),
        "seqkey" | "sequencekey" => Some("seqkey"),
        "uplinkdataplacement" => Some("uplinkdataplacement"),
        "uplinkdatakey" => Some("uplinkdatakey"),
        "uplinkchunksize" => Some("uplinkchunksize"),
        "servermaxheaderbytes" => Some("servermaxheaderbytes"),
        "mode" => Some("mode"),
        _ => None,
    }
}

fn normalized_extra_object<'a>(
    object: &'a serde_json::Map<String, Value>,
) -> XhttpExtraResult<BTreeMap<&'static str, &'a Value>> {
    let mut normalized = BTreeMap::new();
    for (name, value) in object {
        // Xray's JSON decoder ignores fields added by future versions. Keep
        // recognized aliases strict while allowing inert metadata to pass.
        let Some(key) = canonical_extra_key(name) else {
            continue;
        };
        if normalized.insert(key, value).is_some() {
            return Err(XhttpExtraErrorCategory::Shape);
        }
    }
    Ok(normalized)
}

fn optional_extra_string(
    object: &BTreeMap<&'static str, &Value>,
    key: &str,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<Option<String>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(category),
    }
}

fn parse_extra_integer(
    value: &Value,
    minimum: i64,
    maximum: i64,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<i64> {
    let Value::Number(number) = value else {
        return Err(category);
    };
    let value = number.as_i64().ok_or(category)?;
    if value < minimum || value > maximum {
        return Err(category);
    }
    Ok(value)
}

fn parse_extra_range_endpoint(
    value: &Value,
    minimum: i64,
    maximum: i64,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<i64> {
    let value = match value {
        Value::Number(number) => number.as_i64().ok_or(category)?,
        Value::String(value) => value.parse::<i64>().map_err(|_| category)?,
        _ => return Err(category),
    };
    if value < minimum || value > maximum {
        return Err(category);
    }
    Ok(value)
}

fn parse_extra_range_string(
    value: &str,
    minimum: i64,
    maximum: i64,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<(i64, i64)> {
    let (from, to) = if value.is_empty() {
        (0, 0)
    } else if let Ok(value) = value.parse::<i64>() {
        (value, value)
    } else {
        let separator = if value.starts_with('-') {
            value[1..].find('-').map(|index| index + 1)
        } else {
            value.find('-')
        }
        .ok_or(category)?;
        let (from, to) = value.split_at(separator);
        (
            from.parse::<i64>().map_err(|_| category)?,
            to[1..].parse::<i64>().map_err(|_| category)?,
        )
    };
    if from < minimum || from > maximum || to < minimum || to > maximum {
        return Err(category);
    }
    Ok(if from > to { (to, from) } else { (from, to) })
}

fn parse_extra_range(
    value: &Value,
    minimum: i64,
    maximum: i64,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<(i64, i64)> {
    let (from, to) = match value {
        Value::Number(_) => {
            let value = parse_extra_integer(value, minimum, maximum, category)?;
            (value, value)
        }
        Value::String(value) => {
            return parse_extra_range_string(value, minimum, maximum, category);
        }
        Value::Object(object) => {
            let mut from = None;
            let mut to = None;
            for (name, value) in object {
                match normalized_extra_name(name).as_str() {
                    "from" => {
                        if from.is_some() {
                            return Err(XhttpExtraErrorCategory::Shape);
                        }
                        from = Some(parse_extra_range_endpoint(
                            value, minimum, maximum, category,
                        )?);
                    }
                    "to" => {
                        if to.is_some() {
                            return Err(XhttpExtraErrorCategory::Shape);
                        }
                        to = Some(parse_extra_range_endpoint(
                            value, minimum, maximum, category,
                        )?);
                    }
                    _ => return Err(XhttpExtraErrorCategory::UnknownField),
                }
            }
            (from.unwrap_or(0), to.unwrap_or(0))
        }
        _ => return Err(category),
    };
    if from < minimum || from > maximum || to < minimum || to > maximum {
        return Err(category);
    }
    Ok(if from > to { (to, from) } else { (from, to) })
}

fn optional_extra_bool(
    object: &BTreeMap<&'static str, &Value>,
    key: &str,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<bool> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(category),
    }
}

fn optional_extra_range(
    object: &BTreeMap<&'static str, &Value>,
    key: &str,
    minimum: i64,
    maximum: i64,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<Option<(i64, i64)>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_extra_range(value, minimum, maximum, category).map(Some),
    }
}

fn optional_extra_nonnegative(
    object: &BTreeMap<&'static str, &Value>,
    key: &str,
    maximum: u64,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<Option<u64>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            parse_extra_integer(value, 0, maximum as i64, category).map(|value| Some(value as u64))
        }
    }
}

fn optional_extra_integer(
    object: &BTreeMap<&'static str, &Value>,
    key: &str,
    minimum: i64,
    maximum: i64,
    category: XhttpExtraErrorCategory,
) -> XhttpExtraResult<Option<i64>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_extra_integer(value, minimum, maximum, category).map(Some),
    }
}

fn validate_xmux(value: Option<&&Value>) -> XhttpExtraResult<()> {
    let Some(value) = value else { return Ok(()) };
    let Value::Object(object) = value else {
        return if value.is_null() {
            Ok(())
        } else {
            Err(XhttpExtraErrorCategory::Reuse)
        };
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut max_concurrency = None;
    let mut max_connections = None;
    for (name, value) in object {
        let key = normalized_extra_name(name);
        if !matches!(
            key.as_str(),
            "maxconcurrency"
                | "maxconnections"
                | "cmaxreusetimes"
                | "hmaxrequesttimes"
                | "hmaxreusablesecs"
                | "hkeepaliveperiod"
        ) {
            continue;
        }
        if !seen.insert(key.clone()) {
            return Err(XhttpExtraErrorCategory::Shape);
        }
        match key.as_str() {
            "maxconcurrency" | "maxconnections" | "cmaxreusetimes" | "hmaxrequesttimes"
            | "hmaxreusablesecs" => {
                if !value.is_null() {
                    let range = parse_extra_range(
                        value,
                        i32::MIN as i64,
                        i32::MAX as i64,
                        XhttpExtraErrorCategory::Reuse,
                    )?;
                    match key.as_str() {
                        "maxconcurrency" => max_concurrency = Some(range),
                        "maxconnections" => max_connections = Some(range),
                        _ => {}
                    }
                }
            }
            "hkeepaliveperiod" => {
                if !value.is_null() {
                    parse_extra_integer(value, i64::MIN, i64::MAX, XhttpExtraErrorCategory::Reuse)?;
                }
            }
            _ => {}
        }
    }
    if max_concurrency.is_some_and(|(_, to)| to > 0)
        && max_connections.is_some_and(|(_, to)| to > 0)
    {
        return Err(XhttpExtraErrorCategory::Reuse);
    }
    Ok(())
}

fn validate_inert_metadata(
    object: &BTreeMap<&'static str, &Value>,
    placement_key: &str,
    name_key: &str,
) -> XhttpExtraResult<()> {
    let placement =
        optional_extra_string(object, placement_key, XhttpExtraErrorCategory::Placement)?
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "path".into());
    if !matches!(placement.as_str(), "path" | "query" | "header" | "cookie") {
        return Err(XhttpExtraErrorCategory::Placement);
    }
    if let Some(name) = optional_extra_string(object, name_key, XhttpExtraErrorCategory::Placement)?
    {
        if name.len() > 256 || name.bytes().any(|byte| byte <= 32 || byte == 127) {
            return Err(XhttpExtraErrorCategory::Placement);
        }
        if matches!(placement.as_str(), "header" | "cookie") && !name.is_empty() {
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| XhttpExtraErrorCategory::Header)?;
        }
    }
    Ok(())
}

fn optional_header_name(value: Option<String>, default: &str) -> XhttpExtraResult<HeaderName> {
    let value = value
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_string());
    HeaderName::from_bytes(value.as_bytes()).map_err(|_| XhttpExtraErrorCategory::Header)
}

fn is_forbidden_http2_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "content-length"
    )
}

fn parse_xhttp_extra(raw: &str, stream_one: bool) -> Result<XhttpExtra, String> {
    let mut extra = XhttpExtra::default();
    if raw.is_empty() {
        return Ok(extra);
    }
    if !stream_one {
        return Err("Дополнительные параметры XHTTP не поддерживаются".into());
    }
    parse_xhttp_stream_one_extra(raw, &mut extra).map_err(xhttp_extra_error)?;
    Ok(extra)
}

fn parse_xhttp_stream_one_extra(raw: &str, extra: &mut XhttpExtra) -> XhttpExtraResult<()> {
    let value: Value = serde_json::from_str(raw).map_err(|_| XhttpExtraErrorCategory::Shape)?;
    if value.is_null() {
        return Ok(());
    }
    let object = value.as_object().ok_or(XhttpExtraErrorCategory::Shape)?;
    let object = normalized_extra_object(object)?;

    if let Some(value) = object.get("headers") {
        match value {
            Value::Null => {}
            Value::Object(headers) if headers.len() <= 64 => {
                for (name, value) in headers {
                    let name = HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| XhttpExtraErrorCategory::Header)?;
                    if is_forbidden_http2_header(&name)
                        || extra.headers.iter().any(|(existing, _)| existing == &name)
                    {
                        return Err(XhttpExtraErrorCategory::Header);
                    }
                    let value = value.as_str().ok_or(XhttpExtraErrorCategory::Header)?;
                    let value = HeaderValue::from_str(value)
                        .map_err(|_| XhttpExtraErrorCategory::Header)?;
                    extra.headers.push((name, value));
                }
            }
            _ => return Err(XhttpExtraErrorCategory::Header),
        }
    }

    if let Some(value) = object.get("xpaddingbytes") {
        if !value.is_null() {
            let range = parse_extra_range(value, 0, 8192, XhttpExtraErrorCategory::Padding)?;
            // Xray normalizes an all-zero padding range to its default range.
            extra.padding_bytes = if range == (0, 0) {
                (100, 1000)
            } else {
                (range.0 as usize, range.1 as usize)
            };
        }
    }
    extra.padding_obfs_mode = optional_extra_bool(
        &object,
        "xpaddingobfsmode",
        XhttpExtraErrorCategory::Padding,
    )?;
    extra.padding_key =
        optional_extra_string(&object, "xpaddingkey", XhttpExtraErrorCategory::Padding)?
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "x_padding".into());
    if extra.padding_key.len() > 256
        || extra
            .padding_key
            .bytes()
            .any(|byte| byte <= 32 || byte == 127)
    {
        return Err(XhttpExtraErrorCategory::Padding);
    }
    extra.padding_header = optional_header_name(
        optional_extra_string(&object, "xpaddingheader", XhttpExtraErrorCategory::Header)?,
        "X-Padding",
    )?;
    let padding_placement = optional_extra_string(
        &object,
        "xpaddingplacement",
        XhttpExtraErrorCategory::Padding,
    )?
    .filter(|value| !value.is_empty())
    .unwrap_or_else(|| "queryInHeader".into());
    extra.padding_placement = match padding_placement.as_str() {
        "queryInHeader" => XhttpPaddingPlacement::QueryInHeader,
        "query" => XhttpPaddingPlacement::Query,
        "header" => XhttpPaddingPlacement::Header,
        "cookie" => XhttpPaddingPlacement::Cookie,
        _ => return Err(XhttpExtraErrorCategory::Padding),
    };
    if extra.padding_obfs_mode && extra.padding_placement == XhttpPaddingPlacement::Cookie {
        HeaderName::from_bytes(extra.padding_key.as_bytes())
            .map_err(|_| XhttpExtraErrorCategory::Header)?;
    }
    if optional_extra_string(&object, "xpaddingmethod", XhttpExtraErrorCategory::Padding)?
        .is_some_and(|method| !method.is_empty() && method != "repeat-x")
    {
        return Err(XhttpExtraErrorCategory::Padding);
    }
    extra.no_grpc_header =
        optional_extra_bool(&object, "nogrpcheader", XhttpExtraErrorCategory::Header)?;

    // These public Xray settings are valid but do not alter an HTTP/2 stream-one
    // request. Validate their wire types and bounds before ignoring them.
    let _no_sse_header =
        optional_extra_bool(&object, "nosseheader", XhttpExtraErrorCategory::Advisory)?;
    for key in [
        "scmaxeachpostbytes",
        "scminpostsintervalms",
        "scstreamupserversecs",
        "uplinkchunksize",
        "sessionidlength",
    ] {
        optional_extra_range(
            &object,
            key,
            i32::MIN as i64,
            i32::MAX as i64,
            XhttpExtraErrorCategory::Advisory,
        )?;
    }
    optional_extra_integer(
        &object,
        "scmaxbufferedposts",
        i64::MIN,
        i64::MAX,
        XhttpExtraErrorCategory::Advisory,
    )?;
    optional_extra_nonnegative(
        &object,
        "servermaxheaderbytes",
        i32::MAX as u64,
        XhttpExtraErrorCategory::Advisory,
    )?;
    validate_xmux(object.get("xmux"))?;
    if let Some(table) =
        optional_extra_string(&object, "sessionidtable", XhttpExtraErrorCategory::Advisory)?
    {
        if !table.is_ascii() {
            return Err(XhttpExtraErrorCategory::Advisory);
        }
    }
    if object
        .get("downloadsettings")
        .is_some_and(|value| !value.is_null())
    {
        return Err(XhttpExtraErrorCategory::RequestFraming);
    }

    validate_inert_metadata(&object, "sessionplacement", "sessionkey")?;
    validate_inert_metadata(&object, "seqplacement", "seqkey")?;

    let padding_header = if extra.padding_bytes.1 == 0 {
        None
    } else if !extra.padding_obfs_mode {
        Some(http::header::REFERER.clone())
    } else {
        match extra.padding_placement {
            XhttpPaddingPlacement::QueryInHeader | XhttpPaddingPlacement::Header => {
                Some(extra.padding_header.clone())
            }
            XhttpPaddingPlacement::Cookie => Some(http::header::COOKIE.clone()),
            XhttpPaddingPlacement::Query => None,
        }
    };
    if extra.padding_obfs_mode
        && padding_header.as_ref().is_some_and(|name| {
            is_forbidden_http2_header(name)
                || (!extra.no_grpc_header && name == &http::header::CONTENT_TYPE)
        })
    {
        return Err(XhttpExtraErrorCategory::Header);
    }
    if extra.headers.iter().any(|(name, _)| {
        (!extra.no_grpc_header && name == http::header::CONTENT_TYPE)
            || padding_header
                .as_ref()
                .is_some_and(|managed| name == managed)
    }) {
        return Err(XhttpExtraErrorCategory::Header);
    }

    let method = optional_extra_string(
        &object,
        "uplinkhttpmethod",
        XhttpExtraErrorCategory::RequestFraming,
    )?
    .filter(|method| !method.is_empty())
    .unwrap_or_else(|| "POST".into());
    if !method.eq_ignore_ascii_case("POST") {
        return Err(XhttpExtraErrorCategory::RequestFraming);
    }
    if optional_extra_string(
        &object,
        "uplinkdataplacement",
        XhttpExtraErrorCategory::RequestFraming,
    )?
    .filter(|placement| !placement.is_empty())
    .is_some_and(|placement| !matches!(placement.as_str(), "auto" | "body"))
    {
        return Err(XhttpExtraErrorCategory::RequestFraming);
    }
    if let Some(key) = optional_extra_string(
        &object,
        "uplinkdatakey",
        XhttpExtraErrorCategory::RequestFraming,
    )? {
        if key.len() > 256 || key.bytes().any(|byte| byte <= 32 || byte == 127) {
            return Err(XhttpExtraErrorCategory::RequestFraming);
        }
    }
    if optional_extra_string(&object, "mode", XhttpExtraErrorCategory::RequestFraming)?
        .filter(|mode| !mode.is_empty())
        .is_some_and(|mode| mode != "stream-one")
    {
        return Err(XhttpExtraErrorCategory::RequestFraming);
    }
    Ok(())
}

pub(crate) struct Reality {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
}

fn parse_host(url: &url::Url, invalid: &str) -> Result<String, String> {
    let host = match url.host().ok_or_else(|| invalid.to_string())? {
        url::Host::Ipv6(ip) => ip.to_string(),
        h => h.to_string(),
    };
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid.to_string());
    }
    Ok(host)
}

fn parse_query_map(url: &url::Url, dup_err: &str) -> Result<BTreeMap<String, String>, String> {
    let mut query = BTreeMap::new();
    for (key, value) in url.query_pairs() {
        if query.insert(key.into_owned(), value.into_owned()).is_some() {
            return Err(dup_err.to_string());
        }
    }
    Ok(query)
}

fn parse_insecure_flag(allow_insecure: &str, insecure: &str) -> Result<bool, String> {
    match (allow_insecure, insecure) {
        ("1" | "true", "" | "1" | "true") | ("", "1" | "true") => Ok(true),
        ("" | "0" | "false", "" | "0" | "false") => Ok(false),
        _ => Err("Неверный параметр allowInsecure".into()),
    }
}

fn parse_fragment_name(url: &url::Url) -> String {
    percent_decode_str(url.fragment().unwrap_or(""))
        .decode_utf8_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

impl Config {
    pub fn supports_udp(&self) -> bool {
        matches!(self.upstream, Upstream::Vless) && self.xhttp.is_none() && self.grpc.is_none()
    }

    pub fn probe_mode(&self) -> &'static str {
        match &self.upstream {
            Upstream::Vless => "vless",
            Upstream::Socks5 { .. } => "socks5",
            Upstream::Http { .. } if self.tls => "https",
            Upstream::Http { .. } => "http",
        }
    }

    pub fn redacted_secrets(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(3);
        if !self.host.is_empty() {
            out.push(self.host.as_str());
        }
        if let Upstream::Socks5 { auth: Some(auth) } | Upstream::Http { auth: Some(auth) } =
            &self.upstream
        {
            if !auth.user.is_empty() {
                out.push(auth.user.as_str());
            }
            if !auth.pass.is_empty() {
                out.push(auth.pass.as_str());
            }
        }
        out.sort_by_key(|s| std::cmp::Reverse(s.len()));
        out
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let invalid = || {
            "Неверная ссылка VPN или прокси (поддерживаются vless://, socks5://, http://, https://)"
                .to_string()
        };
        if raw.len() > 16 * 1024 {
            return Err(invalid());
        }
        let url = url::Url::parse(raw).map_err(|_| invalid())?;
        match url.scheme() {
            "vless" => Self::parse_vless(url),
            "socks5" | "socks5h" | "http" | "https" => Self::parse_proxy(url),
            _ => Err(invalid()),
        }
    }

    fn parse_proxy(url: url::Url) -> Result<Self, String> {
        let invalid = || "Неверная ссылка прокси".to_string();
        if !matches!(url.path(), "" | "/") {
            return Err("В ссылке прокси не должно быть пути".into());
        }
        let scheme = url.scheme().to_string();
        let is_socks5 = matches!(scheme.as_str(), "socks5" | "socks5h");
        let tls = scheme == "https";
        let host = parse_host(&url, "Неверная ссылка прокси")?;
        let port = url
            .port_or_known_default()
            .filter(|p| *p > 0)
            .ok_or("В ссылке прокси нужен порт 1–65535")?;

        let auth = if !url.username().is_empty() || url.password().is_some() {
            let user = percent_decode_str(url.username())
                .decode_utf8()
                .map_err(|_| invalid())?
                .into_owned();
            let pass = percent_decode_str(url.password().unwrap_or(""))
                .decode_utf8()
                .map_err(|_| invalid())?
                .into_owned();
            if user.chars().any(char::is_control) || pass.chars().any(char::is_control) {
                return Err(invalid());
            }
            if is_socks5 {
                if user.len() > 255 || pass.len() > 255 {
                    return Err("Логин и пароль SOCKS5: максимум 255 байт".into());
                }
            } else {
                if user.contains(':') {
                    return Err("Логин HTTP-прокси не может содержать «:»".into());
                }
                if user.len() > 1024 || pass.len() > 1024 {
                    return Err("Логин и пароль HTTP-прокси слишком длинные".into());
                }
            }
            Some(ProxyAuth { user, pass })
        } else {
            None
        };

        let query = parse_query_map(&url, "Повторяющийся параметр прокси")?;
        let get = |k: &str| query.get(k).map(String::as_str).unwrap_or("");
        let (insecure, server_name) = if tls {
            for key in query.keys() {
                if !matches!(
                    key.as_str(),
                    "allowInsecure" | "insecure" | "sni" | "peer"
                ) {
                    return Err("Неподдерживаемые параметры ссылки HTTPS-прокси".into());
                }
            }
            let insecure = parse_insecure_flag(get("allowInsecure"), get("insecure"))?;
            let server_name = [get("sni"), get("peer"), host.as_str()]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap()
                .to_string();
            reality_tls::pki_types::ServerName::try_from(server_name.clone())
                .map_err(|_| "Неверный SNI HTTPS-прокси")?;
            (insecure, server_name)
        } else {
            if !query.is_empty() {
                return Err("Неподдерживаемые параметры ссылки прокси".into());
            }
            (false, String::new())
        };

        let name = parse_fragment_name(&url);
        let upstream = if is_socks5 {
            Upstream::Socks5 { auth }
        } else {
            Upstream::Http { auth }
        };

        Ok(Self {
            upstream,
            host,
            port,
            uuid: [0; 16],
            tls,
            insecure,
            server_name,
            grpc: None,
            websocket: false,
            xhttp: None,
            ws_host: String::new(),
            ws_path: String::new(),
            name,
            reality: None,
            vision: false,
            flow: String::new(),
            fingerprint: Fingerprint::Rustls,
        })
    }

    fn parse_vless(url: url::Url) -> Result<Self, String> {
        let invalid = || "Неверная ссылка VLESS".to_string();
        if url.scheme() != "vless" || url.password().is_some() || !matches!(url.path(), "" | "/") {
            return Err(invalid());
        }
        let host = parse_host(&url, "Неверная ссылка VLESS")?;
        let port = url
            .port()
            .filter(|p| *p > 0)
            .ok_or("В ссылке VLESS нужен порт 1–65535")?;
        let user = percent_decode_str(url.username())
            .decode_utf8()
            .map_err(|_| invalid())?;
        let uuid_text =
            if user.len() == 36 && [8, 13, 18, 23].iter().all(|i| user.as_bytes()[*i] == b'-') {
                user.replace('-', "")
            } else {
                user.to_string()
            };
        let mut uuid = [0; 16];
        hex::decode_to_slice(&uuid_text, &mut uuid)
            .map_err(|_| "В ссылке VLESS нужен UUID".to_string())?;
        let query = parse_query_map(&url, "Повторяющийся параметр VLESS")?;
        let get = |k: &str| query.get(k).map(String::as_str).unwrap_or("");
        if !matches!(get("encryption"), "" | "none") {
            return Err("Rust VPN пока поддерживает только encryption=none".into());
        }
        let grpc = get("type") == "grpc";
        let (websocket, xhttp) = match get("type") {
            "" | "tcp" | "raw" | "grpc" => (false, false),
            "ws" => (true, false),
            "xhttp" => (false, true),
            _ => return Err("Неподдерживаемый тип транспорта VLESS".into()),
        };
        let stream_one = if xhttp {
            match get("mode") {
                "" | "auto" | "packet-up" => false,
                "stream-one" => true,
                "stream-up" => return Err("Режим XHTTP stream-up не поддерживается".into()),
                _ => return Err("Неверный режим XHTTP".into()),
            }
        } else {
            false
        };
        let tls = match get("security") {
            "" | "none" => false,
            "tls" => true,
            "reality" => true,
            _ => return Err("Неизвестный режим защиты VLESS".into()),
        };
        let vision = match get("flow") {
            "" => false,
            "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => true,
            _ => return Err("Неизвестный flow VLESS".into()),
        };
        if vision && (!tls || websocket || xhttp || grpc) {
            return Err("Vision требует TCP с TLS или REALITY".into());
        }
        let reality = if get("security") == "reality" {
            use base64::{
                Engine,
                engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
            };
            if websocket {
                return Err("REALITY требует TCP".into());
            }
            if xhttp {
                return Err("XHTTP требует обычный TLS".into());
            }
            if get("sni").is_empty() && get("peer").is_empty() {
                return Err("Для REALITY нужен SNI".into());
            }
            let key = URL_SAFE_NO_PAD
                .decode(get("pbk"))
                .or_else(|_| URL_SAFE.decode(get("pbk")))
                .map_err(|_| "Неверный открытый ключ REALITY")?;
            let public_key: [u8; 32] = key
                .try_into()
                .map_err(|_| "Открытый ключ REALITY должен содержать 32 байта")?;
            if public_key == [0; 32] {
                return Err("Неверный открытый ключ REALITY".into());
            }
            let short = hex::decode(get("sid")).map_err(|_| "Неверный short ID REALITY")?;
            if short.len() > 8 {
                return Err("Short ID REALITY: максимум 8 байт".into());
            }
            let mut short_id = [0; 8];
            short_id[..short.len()].copy_from_slice(&short);
            if !get("pqv").is_empty() {
                return Err("ML-DSA REALITY пока не поддерживается".into());
            }
            Some(Reality {
                public_key,
                short_id,
            })
        } else {
            None
        };
        if xhttp {
            if !tls || reality.is_some() {
                return Err("XHTTP требует обычный TLS".into());
            }
            if !get("serviceName").is_empty() {
                return Err("serviceName не используется в XHTTP".into());
            }
            if !get("pbk").is_empty() || !get("sid").is_empty() || !get("pqv").is_empty() {
                return Err("Параметры REALITY нельзя использовать с XHTTP".into());
            }
            if !get("ed").is_empty() {
                return Err("Параметр ed не поддерживается в XHTTP".into());
            }
        }
        let fp_raw = get("fp").trim().to_ascii_lowercase();
        let fingerprint = match fp_raw.as_str() {
            // Xray сам подставляет chrome, когда у REALITY не указан fp. Свежий сервер Xray
            // не принимает голый rustls ClientHello, поэтому такие ссылки делаем как у Xray.
            "" if reality.is_some() => Fingerprint::Chrome133,
            "" | "rustls" | "none" => Fingerprint::Rustls,
            "firefox" | "firefox120" | "firefox148" => {
                if reality.is_some() {
                    Fingerprint::Firefox148
                } else {
                    Fingerprint::Rustls
                }
            }
            "chrome" | "chrome133" | "edge" | "safari" | "ios" | "android" | "random"
            | "randomized" | "qq" | "360" => {
                if reality.is_some() {
                    Fingerprint::Chrome133
                } else {
                    Fingerprint::Rustls
                }
            }
            _ if !tls => Fingerprint::Rustls,
            _ => {
                return Err(format!(
                    "TLS fingerprint «{fp_raw}» не поддерживается в Rust VPN (доступны chrome, chrome133, firefox, edge, safari, ios, android, random, rustls)"
                ));
            }
        };
        if !matches!(get("headerType"), "" | "none")
            || (!tls && (!get("pbk").is_empty() || !get("sid").is_empty()))
        {
            return Err("Неподдерживаемые параметры защиты или заголовка VLESS".into());
        }
        let has_transport_metadata = !get("serviceName").is_empty() || !get("mode").is_empty();
        if has_transport_metadata && !grpc && (websocket || get("security") != "tls") {
            return Err("Этот транспорт VLESS ещё не перенесён в Rust VPN".into());
        }
        // WebSocket needs HTTP/1.1; a raw byte tunnel must not negotiate an outer HTTP/2 session.
        let alpn_raw = get("alpn").trim();
        if !alpn_raw.is_empty() {
            let tokens: Vec<&str> = alpn_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if tokens.is_empty() || !tokens.iter().all(|t| matches!(*t, "h2" | "http/1.1")) {
                return Err("Rust VPN поддерживает только ALPN h2 и http/1.1".into());
            }
            if websocket && !tokens.contains(&"http/1.1") {
                return Err("WebSocket требует ALPN http/1.1".into());
            }
            if grpc && !tokens.contains(&"h2") {
                return Err("gRPC требует ALPN h2".into());
            }
            if xhttp && !tokens.contains(&"h2") {
                return Err("XHTTP требует ALPN h2".into());
            }
        }
        let server_name = [get("sni"), get("peer"), host.as_str()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap()
            .to_string();
        reality_tls::pki_types::ServerName::try_from(server_name.clone())
            .map_err(|_| "Неверный SNI VLESS")?;
        let insecure = parse_insecure_flag(get("allowInsecure"), get("insecure"))?;
        let grpc = if grpc {
            if !tls || insecure {
                return Err("gRPC требует TLS с проверкой или REALITY".into());
            }
            if reality.is_none() && ["pbk","sid","pqv"].iter().any(|key| !get(key).is_empty()) {
                return Err("Параметры REALITY без security=reality".into());
            }
            Some(crate::grpc::endpoint(
                get("serviceName"), get("mode"), get("multiMode"), get("authority"), &server_name
            )?)
        } else { None };
        let authority = if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let ws_host = if get("host").is_empty() {
            authority
        } else {
            get("host").to_string()
        };
        if ws_host.is_empty()
            || ws_host.len() > 1024
            || ws_host
                .bytes()
                .any(|c| c <= 32 || c >= 127 || b"/\\@?#".contains(&c))
        {
            return Err(if xhttp {
                "Неверный Host XHTTP"
            } else {
                "Неверный Host WebSocket"
            }
            .into());
        }
        let ws_path = if grpc.is_some() || get("path").is_empty() {
            "/"
        } else {
            get("path")
        }
        .to_string();
        if (!xhttp && !ws_path.starts_with('/'))
            || ws_path.len() > 4096
            || ws_path.bytes().any(|c| c <= 32 || c == 127 || c == b'#')
        {
            return Err(if xhttp {
                "Неверный путь XHTTP"
            } else {
                "Неверный путь WebSocket"
            }
            .into());
        }
        if websocket
            && (ws_path.contains("?ed=") || ws_path.contains("&ed=") || !get("ed").is_empty())
        {
            return Err("WebSocket early data ещё не перенесены в Rust VPN".into());
        }
        let xhttp = if xhttp {
            let authority = if get("host").is_empty() {
                if server_name.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
                    format!("[{server_name}]")
                } else {
                    server_name.clone()
                }
            } else {
                get("host").to_string()
            };
            if authority.is_empty()
                || authority.len() > 1024
                || authority
                    .bytes()
                    .any(|c| c <= 32 || c >= 127 || b"/\\@?#".contains(&c))
                || http::uri::Authority::from_str(&authority).is_err()
            {
                return Err("Неверный Host XHTTP".into());
            }
            let (mut path, query) = if get("path").is_empty() {
                ("/".to_string(), String::new())
            } else {
                let mut parts = get("path").splitn(2, '?');
                (
                    parts.next().unwrap_or_default().to_string(),
                    parts.next().unwrap_or_default().to_string(),
                )
            };
            if !path.starts_with('/') {
                path.insert(0, '/');
            }
            if !path.ends_with('/') {
                path.push('/');
            }
            let path_and_query = if query.is_empty() {
                path.clone()
            } else {
                format!("{path}?{query}")
            };
            if path.len() + query.len() > 4096
                || path.bytes().any(|c| c <= 32 || c == 127 || c == b'#')
                || query.bytes().any(|c| c <= 32 || c == 127 || c == b'#')
                || http::uri::PathAndQuery::from_str(&path_and_query).is_err()
            {
                return Err("Неверный путь XHTTP".into());
            }
            let extra = parse_xhttp_extra(get("extra"), stream_one)?;
            Some(XhttpConfig {
                authority,
                path,
                query,
                stream_one,
                extra,
            })
        } else {
            None
        };
        let name = parse_fragment_name(&url);
        Ok(Self {
            upstream: Upstream::Vless,
            host,
            port,
            uuid,
            tls,
            insecure,
            server_name,
            grpc,
            websocket,
            xhttp,
            ws_host,
            ws_path,
            name,
            reality,
            vision,
            flow: get("flow").to_string(),
            fingerprint,
        })
    }

    pub fn info(&self) -> Value {
        match &self.upstream {
            Upstream::Vless => {
                let mut info = json!({
                    "host": self.host,
                    "port": self.port,
                    "name": self.name,
                    "network": if self.grpc.is_some() { "grpc" } else if self.xhttp.is_some() { "xhttp" } else if self.websocket { "ws" } else { "tcp" },
                    "security": if self.reality.is_some() { "reality" } else if self.tls { "tls" } else { "none" },
                    "flow": self.flow,
                    "fingerprint": if self.tls { self.fingerprint.name() } else { "" },
                });
                if self.xhttp.is_some() {
                    info["mode"] = json!(
                        if self.xhttp.as_ref().is_some_and(|xhttp| xhttp.stream_one) {
                            "stream-one"
                        } else {
                            "packet-up"
                        }
                    );
                }
                info
            }
            Upstream::Socks5 { auth } => json!({
                "host": self.host,
                "port": self.port,
                "name": self.name,
                "network": "socks5",
                "security": if auth.is_some() { "auth" } else { "none" },
                "flow": "",
                "fingerprint": "",
            }),
            Upstream::Http { auth } => json!({
                "host": self.host,
                "port": self.port,
                "name": self.name,
                "network": if self.tls { "https" } else { "http" },
                "security": if self.tls { "tls" } else if auth.is_some() { "auth" } else { "none" },
                "flow": "",
                "fingerprint": if self.tls { self.fingerprint.name() } else { "" },
            }),
        }
    }
}

#[cfg(test)]
mod xhttp_extra_tests {
    use super::*;

    fn assert_xhttp_error_category(raw: &str, category: XhttpExtraErrorCategory) {
        let error = match parse_xhttp_extra(raw, true) {
            Ok(_) => panic!("invalid XHTTP extras accepted"),
            Err(error) => error,
        };
        assert_eq!(
            error,
            xhttp_extra_error(category),
            "unexpected error category"
        );
    }

    #[test]
    fn stream_one_parses_supported_request_extras() {
        let extra = parse_xhttp_extra(
            r#"{"HEADERS":{"x-test":"ok"},"X_Padding_Bytes":{"FROM":128,"TO":"256"},"NoGRPCHeader":true,"uplinkHTTPMethod":"POST","uplinkDataPlacement":"body"}"#,
            true,
        )
        .unwrap();
        assert_eq!(extra.headers[0].0, HeaderName::from_static("x-test"));
        assert_eq!(extra.padding_bytes, (128, 256));
        assert!(extra.no_grpc_header);
    }

    #[test]
    fn stream_one_accepts_validated_public_inert_xray_settings_and_aliases() {
        let extra = parse_xhttp_extra(
            r#"{
                "NoSSEHeader": true,
                "SCMaxEachPostBytes": "128-4096",
                "scMinPostsIntervalMs": "0-30",
                "scMaxBufferedPosts": 9223372036854775807,
                "scStreamUpServerSecs": "80-20",
                "uplinkChunkSize": "2147483647",
                "sessionIDTable": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "sessionIDLength": "6-8",
                "Xmux": {
                    "MaxConcurrency": "2-8",
                    "cMaxReuseTimes": "10-20",
                    "hMaxRequestTimes": "10-20",
                    "hMaxReusableSecs": "30-60",
                    "hKeepAlivePeriod": 9223372036854775807
                },
                "SessionIDPlacement": "header",
                "sessionIDKey": "X-Session",
                "SeqPlacement": "query",
                "seqKey": "x_seq",
                "downloadSettings": null,
                "serverMaxHeaderBytes": 2147483647,
                "Mode": "stream-one",
                "xPaddingPlacement": "queryInHeader"
            }"#,
            true,
        )
        .unwrap();
        assert_eq!(extra.padding_bytes, (100, 1000));
        assert_eq!(
            parse_extra_range(
                &json!("80-20"),
                i32::MIN as i64,
                i32::MAX as i64,
                XhttpExtraErrorCategory::Advisory,
            ),
            Ok((20, 80))
        );
        assert_eq!(
            parse_extra_range(
                &json!("-2147483648"),
                i32::MIN as i64,
                i32::MAX as i64,
                XhttpExtraErrorCategory::Advisory,
            ),
            Ok((i32::MIN as i64, i32::MIN as i64))
        );
        assert!(parse_xhttp_extra(r#"{"sessionIDLength":-1}"#, true).is_ok());
        assert_eq!(
            parse_xhttp_extra(r#"{"xPaddingBytes":0}"#, true)
                .unwrap()
                .padding_bytes,
            (100, 1000)
        );
    }

    #[test]
    fn reports_safe_fixed_categories_for_invalid_public_options() {
        for (extra, category) in [
            (r#"{"headers":[]}"#, XhttpExtraErrorCategory::Header),
            (
                r#"{"xPaddingMethod":"tokenish"}"#,
                XhttpExtraErrorCategory::Padding,
            ),
            (
                r#"{"xmux":{"hKeepAlivePeriod":"1"}}"#,
                XhttpExtraErrorCategory::Reuse,
            ),
            (
                r#"{"sessionPlacement":"body"}"#,
                XhttpExtraErrorCategory::Placement,
            ),
            (
                r#"{"uplinkHTTPMethod":"GET"}"#,
                XhttpExtraErrorCategory::RequestFraming,
            ),
            ("not json", XhttpExtraErrorCategory::Shape),
            (
                r#"{"uplinkHTTPMethod":"POST","UplinkHttpMethod":"POST"}"#,
                XhttpExtraErrorCategory::Shape,
            ),
            (
                r#"{"xmux":{"maxConcurrency":"2","Max-Concurrency":"3"}}"#,
                XhttpExtraErrorCategory::Shape,
            ),
            (
                r#"{"xPaddingBytes":"-1-128"}"#,
                XhttpExtraErrorCategory::Padding,
            ),
            (
                r#"{"noSSEHeader":"true"}"#,
                XhttpExtraErrorCategory::Advisory,
            ),
            (
                r#"{"xPaddingPlacement":"HEADER"}"#,
                XhttpExtraErrorCategory::Padding,
            ),
            (
                r#"{"uplinkDataPlacement":"BODY"}"#,
                XhttpExtraErrorCategory::RequestFraming,
            ),
            (
                r#"{"sessionPlacement":"HEADER"}"#,
                XhttpExtraErrorCategory::Placement,
            ),
            (
                r#"{"scMaxEachPostBytes":{"from":1,"other":2}}"#,
                XhttpExtraErrorCategory::UnknownField,
            ),
            (
                r#"{"xmux":{"maxConcurrency":{"from":1,"other":2}}}"#,
                XhttpExtraErrorCategory::UnknownField,
            ),
            (
                r#"{"xmux":{"maxConcurrency":"4-8","maxConnections":"3"}}"#,
                XhttpExtraErrorCategory::Reuse,
            ),
            (
                r#"{"sessionIDTable":42}"#,
                XhttpExtraErrorCategory::Advisory,
            ),
            (
                r#"{"sessionIDTable":"é"}"#,
                XhttpExtraErrorCategory::Advisory,
            ),
            (
                r#"{"uplinkChunkSize":"1-2147483648"}"#,
                XhttpExtraErrorCategory::Advisory,
            ),
            (
                r#"{"scMaxBufferedPosts":9223372036854775808}"#,
                XhttpExtraErrorCategory::Advisory,
            ),
            (
                r#"{"xmux":{"hKeepAlivePeriod":9223372036854775808}}"#,
                XhttpExtraErrorCategory::Reuse,
            ),
            (
                r#"{"sessionIDLength":"1-2147483648"}"#,
                XhttpExtraErrorCategory::Advisory,
            ),
            (
                r#"{"scMaxEachPostBytes":"1-2147483648"}"#,
                XhttpExtraErrorCategory::Advisory,
            ),
            (
                r#"{"downloadSettings":{}}"#,
                XhttpExtraErrorCategory::RequestFraming,
            ),
            (
                r#"{"mode":"packet-up"}"#,
                XhttpExtraErrorCategory::RequestFraming,
            ),
            (r#"[]"#, XhttpExtraErrorCategory::Shape),
        ] {
            assert_xhttp_error_category(extra, category);
        }
    }

    #[test]
    fn packet_up_rejects_explicit_extras_as_before() {
        for extra in [
            "null",
            "{}",
            r#"{"headers":{"x-test":"ok"}}"#,
            r#"{"xPaddingBytes":0}"#,
        ] {
            assert!(parse_xhttp_extra(extra, false).is_err(), "accepted {extra}");
        }
    }

    #[test]
    fn rejects_forbidden_and_managed_custom_http2_headers() {
        for header in [
            "Host",
            "Connection",
            "Keep-Alive",
            "Proxy-Connection",
            "Transfer-Encoding",
            "Upgrade",
            "TE",
            "Content-Length",
            "Content-Type",
            "Referer",
        ] {
            let extra = format!(r#"{{"headers":{{"{header}":"value"}}}}"#);
            assert!(
                parse_xhttp_extra(&extra, true).is_err(),
                "forbidden header accepted"
            );
        }
        assert!(
            parse_xhttp_extra(
                r#"{"xPaddingObfsMode":true,"headers":{"x-padding":"user"}}"#,
                true,
            )
            .is_err()
        );
        assert!(
            parse_xhttp_extra(
                r#"{"xPaddingObfsMode":true,"xPaddingHeader":"Content-Type"}"#,
                true,
            )
            .is_err()
        );
        let content_type = parse_xhttp_extra(
            r#"{"headers":{"Content-Type":"application/custom"},"noGRPCHeader":true}"#,
            true,
        )
        .unwrap();
        assert!(content_type.no_grpc_header);
    }

    #[test]
    fn ignores_unknown_future_top_level_and_xmux_metadata() {
        let extra = parse_xhttp_extra(
            r#"{
                "futureExtraFieldForTest":{"opaque":[1,true,"later"]},
                "headers":{"x-test":"ok"},
                "xPaddingBytes":"128-256",
                "xmux":{
                    "futureXmuxOptionForTest":{"opaque":"later"},
                    "maxConcurrency":"2-8"
                }
            }"#,
            true,
        )
        .unwrap();
        assert_eq!(extra.headers.len(), 1);
        assert_eq!(extra.headers[0].0, HeaderName::from_static("x-test"));
        assert_eq!(extra.headers[0].1, HeaderValue::from_static("ok"));
        assert_eq!(extra.padding_bytes, (128, 256));
    }
}
