//! A small JSON pull parser: it reads the few fields needed and skips the rest without building
//! it. Skipping is iterative, so deep nesting cannot overflow the stack.

/// A JSON text being read; `name` names it in errors ("drivers.json is not valid: ...").
pub struct Json<'a> {
    name: &'a str,
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

pub type JsonResult<T> = Result<T, String>;

impl<'a> Json<'a> {
    pub fn new(s: &'a str, name: &'a str) -> Json<'a> {
        let s = s.strip_prefix('\u{feff}').unwrap_or(s);
        Json { name, s, b: s.as_bytes(), i: 0 }
    }

    pub fn err<T>(&self, what: &str) -> JsonResult<T> {
        Err(format!("{} is not valid: {} at byte {}", self.name, what, self.i))
    }

    /// The next character that is not white space, left unread; None at the end.
    pub fn peek(&mut self) -> Option<u8> {
        while let Some(c) = self.b.get(self.i) {
            if !matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
                return Some(*c);
            }
            self.i += 1;
        }
        None
    }

    fn eat(&mut self, c: u8) -> JsonResult<()> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            self.err(&format!("'{}' expected", c as char))
        }
    }

    fn hex4(&mut self) -> JsonResult<u32> {
        let v = self.s.get(self.i..self.i + 4).filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit())).and_then(|h| u32::from_str_radix(h, 16).ok());
        match v {
            Some(v) => {
                self.i += 4;
                Ok(v)
            }
            None => self.err("invalid \\u escape"),
        }
    }

    fn string(&mut self) -> JsonResult<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        let mut start = self.i;
        loop {
            match self.b.get(self.i) {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    out.push_str(&self.s[start..self.i]);
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    out.push_str(&self.s[start..self.i]);
                    let Some(&e) = self.b.get(self.i + 1) else { return self.err("unterminated string") };
                    self.i += 2;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) && self.s[self.i..].starts_with("\\u") {
                                let back = self.i;
                                self.i += 2;
                                let low = self.hex4()?;
                                if (0xDC00..0xE000).contains(&low) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                } else {
                                    self.i = back;
                                }
                            }
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return self.err("invalid escape"),
                    }
                    start = self.i;
                }
                Some(c) if *c < 0x20 => return self.err("control character in a string"),
                Some(_) => self.i += 1,
            }
        }
    }

    /// Skips one value of any kind.
    pub fn skip(&mut self) -> JsonResult<()> {
        let mut open: Vec<u8> = Vec::new();
        loop {
            match self.peek() {
                None => return self.err("unexpected end"),
                Some(b'"') => {
                    self.i += 1;
                    loop {
                        match self.b.get(self.i) {
                            None => return self.err("unterminated string"),
                            Some(b'"') => break,
                            Some(b'\\') => self.i += 2,
                            Some(_) => self.i += 1,
                        }
                    }
                    self.i += 1;
                }
                Some(b'{') => {
                    open.push(b'}');
                    self.i += 1;
                    continue;
                }
                Some(b'[') => {
                    open.push(b']');
                    self.i += 1;
                    continue;
                }
                Some(c @ (b'}' | b']')) => {
                    if open.pop() != Some(c) {
                        return self.err("unbalanced brackets");
                    }
                    self.i += 1;
                }
                Some(b',' | b':') if !open.is_empty() => {
                    self.i += 1;
                    continue;
                }
                Some(c) if c == b'-' || c.is_ascii_alphanumeric() => {
                    while self.b.get(self.i).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+' | b'.')) {
                        self.i += 1;
                    }
                }
                Some(_) => return self.err("unexpected character"),
            }
            if open.is_empty() {
                return Ok(());
            }
        }
    }

    /// The value if it is a string; any other value is skipped.
    pub fn opt_string(&mut self) -> JsonResult<Option<String>> {
        if self.peek() == Some(b'"') {
            self.string().map(Some)
        } else {
            self.skip().map(|_| None)
        }
    }

    /// Calls `f` for each element of an array (`f` consumes it). False, and the value skipped,
    /// when it is not an array.
    pub fn array(&mut self, mut f: impl FnMut(&mut Self) -> JsonResult<()>) -> JsonResult<bool> {
        if self.peek() != Some(b'[') {
            return self.skip().map(|_| false);
        }
        self.i += 1;
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(true);
        }
        loop {
            f(self)?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(true);
                }
                _ => return self.err("',' or ']' expected"),
            }
        }
    }

    /// Calls `f` for each member of an object, with its key (`f` consumes the value). False,
    /// and the value skipped, when it is not an object.
    pub fn object(&mut self, mut f: impl FnMut(&mut Self, &str) -> JsonResult<()>) -> JsonResult<bool> {
        if self.peek() != Some(b'{') {
            return self.skip().map(|_| false);
        }
        self.i += 1;
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(true);
        }
        loop {
            if self.peek() != Some(b'"') {
                return self.err("key expected");
            }
            let key = self.string()?;
            self.eat(b':')?;
            f(self, &key)?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(true);
                }
                _ => return self.err("',' or '}' expected"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lone_surrogate() {
        // A lone surrogate becomes a replacement character
        assert_eq!(Json::new(r#""\ud800x""#, "test").string().unwrap(), "\u{FFFD}x");
        assert_eq!(Json::new(r#""\ud83d\ude00""#, "test").string().unwrap(), "\u{1F600}");
    }
}
