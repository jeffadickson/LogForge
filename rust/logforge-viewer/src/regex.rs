//! Zero-dependency linear-time Thompson NFA regex engine (ReDoS-proof).
//! Supports `.`, `^`, `$`, `\b`, `\B`, `\d`/`\D`/`\w`/`\W`/`\s`/`\S`, `[a-z]`, `[^...]`,
//! `(...)`, `(?:...)`, `|`, `*`, `+`, `?`, `{m}`, `{m,}`, `{m,n}`, and `(?i)`.

const MAX_STATES: usize = 4096;
const MAX_REPEAT_COUNT: usize = 256;

#[derive(Debug, Clone)]
pub struct Regex {
    states: Vec<State>,
    start: usize,
    case_insensitive: bool,
}

#[derive(Debug, Clone)]
enum CharMatcher {
    Any,
    Literal(char),
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        specials: Vec<CharMatcher>,
    },
}

#[derive(Debug, Clone)]
enum AssertKind {
    Start,
    End,
    WordBoundary,
    NotWordBoundary,
}

#[derive(Debug, Clone)]
enum State {
    Match,
    Char(CharMatcher, usize),
    Split(usize, usize),
    Assert(AssertKind, usize),
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Matcher(CharMatcher),
    Assert(AssertKind),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        node: Box<Ast>,
        min: usize,
        max: Option<usize>,
    },
}

impl CharMatcher {
    fn fold_char(c: char, ci: bool) -> char {
        if ci {
            c.to_ascii_lowercase()
        } else {
            c
        }
    }

    fn matches(&self, raw: char, ci: bool) -> bool {
        match self {
            CharMatcher::Any => raw != '\n',
            CharMatcher::Literal(expected) => Self::fold_char(raw, ci) == Self::fold_char(*expected, ci),
            CharMatcher::Digit => raw.is_ascii_digit(),
            CharMatcher::NotDigit => !raw.is_ascii_digit(),
            CharMatcher::Word => raw.is_ascii_alphanumeric() || raw == '_',
            CharMatcher::NotWord => !(raw.is_ascii_alphanumeric() || raw == '_'),
            CharMatcher::Space => raw.is_whitespace(),
            CharMatcher::NotSpace => !raw.is_whitespace(),
            CharMatcher::Class {
                negated,
                ranges,
                specials,
            } => {
                let folded = Self::fold_char(raw, ci);
                let mut hit = false;
                for &(lo, hi) in ranges {
                    let flo = Self::fold_char(lo, ci);
                    let fhi = Self::fold_char(hi, ci);
                    let (a, b) = if flo <= fhi { (flo, fhi) } else { (fhi, flo) };
                    if folded >= a && folded <= b {
                        hit = true;
                        break;
                    }
                }
                if !hit {
                    for sp in specials {
                        if sp.matches(raw, ci) {
                            hit = true;
                            break;
                        }
                    }
                }
                if *negated { !hit } else { hit }
            }
        }
    }
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    ci_flag: bool,
}

impl Parser {
    fn new(pattern: &str, ci: bool) -> Result<(Ast, bool), String> {
        let mut p = Self {
            chars: pattern.chars().collect(),
            pos: 0,
            ci_flag: ci,
        };
        if p.starts_with("(?i)") {
            p.ci_flag = true;
            p.pos += 4;
        }
        let ast = p.parse_alt(0)?;
        if p.pos < p.chars.len() {
            return Err(format!("Unexpected token at index {}", p.pos));
        }
        Ok((ast, p.ci_flag))
    }

    fn starts_with(&self, s: &str) -> bool {
        let rem: String = self.chars[self.pos..].iter().collect();
        rem.starts_with(s)
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Ast, String> {
        if depth > 64 {
            return Err("Regex nesting depth limit exceeded".into());
        }
        let mut branches = vec![self.parse_concat(depth)?];
        while self.peek() == Some('|') {
            self.next();
            branches.push(self.parse_concat(depth)?);
        }
        if branches.len() == 1 {
            Ok(branches.into_iter().next().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self, depth: usize) -> Result<Ast, String> {
        let mut seq = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            seq.push(self.parse_quantified(depth)?);
        }
        if seq.is_empty() {
            Ok(Ast::Empty)
        } else if seq.len() == 1 {
            Ok(seq.into_iter().next().unwrap())
        } else {
            Ok(Ast::Concat(seq))
        }
    }

    fn parse_quantified(&mut self, depth: usize) -> Result<Ast, String> {
        let mut atom = self.parse_atom(depth)?;
        while let Some(c) = self.peek() {
            match c {
                '*' => {
                    self.next();
                    if self.peek() == Some('?') {
                        self.next();
                    }
                    atom = Ast::Repeat {
                        node: Box::new(atom),
                        min: 0,
                        max: None,
                    };
                }
                '+' => {
                    self.next();
                    if self.peek() == Some('?') {
                        self.next();
                    }
                    atom = Ast::Repeat {
                        node: Box::new(atom),
                        min: 1,
                        max: None,
                    };
                }
                '?' => {
                    self.next();
                    if self.peek() == Some('?') {
                        self.next();
                    }
                    atom = Ast::Repeat {
                        node: Box::new(atom),
                        min: 0,
                        max: Some(1),
                    };
                }
                '{' => {
                    let saved = self.pos;
                    if let Some((min, max)) = self.try_parse_brace_quantifier()? {
                        if self.peek() == Some('?') {
                            self.next();
                        }
                        atom = Ast::Repeat {
                            node: Box::new(atom),
                            min,
                            max,
                        };
                    } else {
                        self.pos = saved;
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(atom)
    }

    fn try_parse_brace_quantifier(&mut self) -> Result<Option<(usize, Option<usize>)>, String> {
        if self.next() != Some('{') {
            return Ok(None);
        }
        let min = match self.read_uint() {
            Some(v) => v,
            None => return Ok(None),
        };
        let max = if self.peek() == Some(',') {
            self.next();
            if self.peek() == Some('}') {
                None
            } else {
                Some(match self.read_uint() {
                    Some(v) => v,
                    None => return Ok(None),
                })
            }
        } else {
            Some(min)
        };
        if self.next() != Some('}') {
            return Ok(None);
        }
        if let Some(mx) = max {
            if mx < min {
                return Err("Invalid brace quantifier {min,max} where max < min".into());
            }
        }
        if min > MAX_REPEAT_COUNT || max.unwrap_or(0) > MAX_REPEAT_COUNT {
            return Err("Brace quantifier exceeds safe repetition bound (256)".into());
        }
        Ok(Some((min, max)))
    }

    fn read_uint(&mut self) -> Option<usize> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return None;
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<usize>().ok()
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Ast, String> {
        let c = self.next().ok_or_else(|| "Unexpected end of regex".to_string())?;
        match c {
            '^' => Ok(Ast::Assert(AssertKind::Start)),
            '$' => Ok(Ast::Assert(AssertKind::End)),
            '.' => Ok(Ast::Matcher(CharMatcher::Any)),
            '*' | '+' | '?' => Err(format!("Quantifier '{c}' has nothing to repeat")),
            '(' => {
                if self.starts_with("?:") {
                    self.pos += 2;
                } else if self.starts_with("?i:") {
                    self.ci_flag = true;
                    self.pos += 3;
                }
                let inner = self.parse_alt(depth + 1)?;
                if self.next() != Some(')') {
                    return Err("Unclosed '(' group in regex".into());
                }
                Ok(inner)
            }
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape_atom(),
            lit => Ok(Ast::Matcher(CharMatcher::Literal(lit))),
        }
    }

    fn parse_escape_atom(&mut self) -> Result<Ast, String> {
        let c = self.next().ok_or_else(|| "Trailing '\\' in regex".to_string())?;
        match c {
            'd' => Ok(Ast::Matcher(CharMatcher::Digit)),
            'D' => Ok(Ast::Matcher(CharMatcher::NotDigit)),
            'w' => Ok(Ast::Matcher(CharMatcher::Word)),
            'W' => Ok(Ast::Matcher(CharMatcher::NotWord)),
            's' => Ok(Ast::Matcher(CharMatcher::Space)),
            'S' => Ok(Ast::Matcher(CharMatcher::NotSpace)),
            'b' => Ok(Ast::Assert(AssertKind::WordBoundary)),
            'B' => Ok(Ast::Assert(AssertKind::NotWordBoundary)),
            'n' => Ok(Ast::Matcher(CharMatcher::Literal('\n'))),
            'r' => Ok(Ast::Matcher(CharMatcher::Literal('\r'))),
            't' => Ok(Ast::Matcher(CharMatcher::Literal('\t'))),
            other => Ok(Ast::Matcher(CharMatcher::Literal(other))),
        }
    }

    fn parse_char_class(&mut self) -> Result<Ast, String> {
        let mut negated = false;
        if self.peek() == Some('^') {
            self.next();
            negated = true;
        }
        let mut ranges = Vec::new();
        let mut specials = Vec::new();
        let mut first = true;

        while let Some(c) = self.next() {
            if c == ']' && !first {
                return Ok(Ast::Matcher(CharMatcher::Class {
                    negated,
                    ranges,
                    specials,
                }));
            }
            first = false;

            let item = if c == '\\' {
                match self.next() {
                    Some('d') => {
                        specials.push(CharMatcher::Digit);
                        continue;
                    }
                    Some('D') => {
                        specials.push(CharMatcher::NotDigit);
                        continue;
                    }
                    Some('w') => {
                        specials.push(CharMatcher::Word);
                        continue;
                    }
                    Some('W') => {
                        specials.push(CharMatcher::NotWord);
                        continue;
                    }
                    Some('s') => {
                        specials.push(CharMatcher::Space);
                        continue;
                    }
                    Some('S') => {
                        specials.push(CharMatcher::NotSpace);
                        continue;
                    }
                    Some('n') => '\n',
                    Some('r') => '\r',
                    Some('t') => '\t',
                    Some(other) => other,
                    None => return Err("Unclosed character class after '\\'".into()),
                }
            } else {
                c
            };

            if self.peek() == Some('-') && self.chars.get(self.pos + 1).copied() != Some(']') {
                self.next(); // consume '-'
                let end_c = match self.next() {
                    Some('\\') => match self.next() {
                        Some('n') => '\n',
                        Some('r') => '\r',
                        Some('t') => '\t',
                        Some(other) => other,
                        None => return Err("Unclosed range escape in character class".into()),
                    },
                    Some(other) => other,
                    None => return Err("Unclosed range in character class".into()),
                };
                ranges.push((item, end_c));
            } else {
                ranges.push((item, item));
            }
        }
        Err("Unclosed '[' character class".into())
    }
}

struct Compiler {
    states: Vec<State>,
}

impl Compiler {
    fn new() -> Self {
        Self { states: Vec::new() }
    }

    fn alloc(&mut self, state: State) -> Result<usize, String> {
        if self.states.len() >= MAX_STATES {
            return Err("Compiled regex exceeds state limit (4096)".into());
        }
        let id = self.states.len();
        self.states.push(state);
        Ok(id)
    }

    /// Compiles AST so that matching it enters `start` and continues into `next`.
    fn compile_into(&mut self, ast: &Ast, next: usize) -> Result<usize, String> {
        match ast {
            Ast::Empty => Ok(next),
            Ast::Matcher(m) => self.alloc(State::Char(m.clone(), next)),
            Ast::Assert(a) => self.alloc(State::Assert(a.clone(), next)),
            Ast::Concat(items) => {
                let mut cur = next;
                for item in items.iter().rev() {
                    cur = self.compile_into(item, cur)?;
                }
                Ok(cur)
            }
            Ast::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let last = iter.next().ok_or_else(|| "Empty alternation".to_string())?;
                let mut acc = self.compile_into(last, next)?;
                for br in iter {
                    let s = self.compile_into(br, next)?;
                    acc = self.alloc(State::Split(s, acc))?;
                }
                Ok(acc)
            }
            Ast::Repeat { node, min, max } => match max {
                None => {
                    // Build min mandatory copies, followed by 0-or-more loop
                    let loop_split = self.alloc(State::Split(0, next))?;
                    let body_start = self.compile_into(node, loop_split)?;
                    self.states[loop_split] = State::Split(body_start, next);

                    let mut cur = loop_split;
                    for _ in 0..*min {
                        cur = self.compile_into(node, cur)?;
                    }
                    Ok(cur)
                }
                Some(mx) => {
                    let mut cur = next;
                    for _ in *min..*mx {
                        let body = self.compile_into(node, cur)?;
                        cur = self.alloc(State::Split(body, cur))?;
                    }
                    for _ in 0..*min {
                        cur = self.compile_into(node, cur)?;
                    }
                    Ok(cur)
                }
            },
        }
    }
}

impl Regex {
    pub fn compile(pattern: &str, case_insensitive: bool) -> Result<Self, String> {
        let (ast, ci) = Parser::new(pattern, case_insensitive)?;
        let mut comp = Compiler::new();
        let match_id = comp.alloc(State::Match)?;
        let start = comp.compile_into(&ast, match_id)?;
        Ok(Self {
            states: comp.states,
            start,
            case_insensitive: ci,
        })
    }

    pub fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let n_states = self.states.len();
        let mut gen = vec![0usize; n_states];
        let mut cur_gen = 1usize;
        let mut cur = Vec::with_capacity(32);

        self.add_state(self.start, &mut cur, &mut gen, cur_gen, None, chars.first().copied());
        if cur.iter().any(|&id| matches!(self.states[id], State::Match)) {
            return true;
        }

        for pos in 0..chars.len() {
            let ch = chars[pos];
            let after_ch = chars.get(pos + 1).copied();
            cur_gen += 1;
            let mut next = Vec::with_capacity(cur.len().max(8));

            for &sid in &cur {
                if let State::Char(ref m, target) = self.states[sid] {
                    if m.matches(ch, self.case_insensitive) {
                        self.add_state(target, &mut next, &mut gen, cur_gen, Some(ch), after_ch);
                    }
                }
            }
            // Seed unanchored new match attempt at pos + 1 in the same linear O(N) pass
            self.add_state(self.start, &mut next, &mut gen, cur_gen, Some(ch), after_ch);

            if next.iter().any(|&id| matches!(self.states[id], State::Match)) {
                return true;
            }
            cur = next;
        }
        false
    }

    pub fn is_full_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        self.matches_exact_from(&chars, 0)
    }

    fn matches_exact_from(&self, chars: &[char], start_idx: usize) -> bool {
        let n_states = self.states.len();
        let mut gen = vec![0usize; n_states];
        let mut cur_gen = 1usize;
        let mut cur = Vec::with_capacity(32);

        let prev_char = if start_idx > 0 { Some(chars[start_idx - 1]) } else { None };
        let next_char = chars.get(start_idx).copied();
        self.add_state(self.start, &mut cur, &mut gen, cur_gen, prev_char, next_char);

        for pos in start_idx..chars.len() {
            if cur.is_empty() {
                return false;
            }
            let ch = chars[pos];
            let after_ch = chars.get(pos + 1).copied();
            cur_gen += 1;
            let mut next = Vec::with_capacity(cur.len());

            for &sid in &cur {
                if let State::Char(ref m, target) = self.states[sid] {
                    if m.matches(ch, self.case_insensitive) {
                        self.add_state(target, &mut next, &mut gen, cur_gen, Some(ch), after_ch);
                    }
                }
            }
            cur = next;
        }
        cur.iter().any(|&id| matches!(self.states[id], State::Match))
    }

    fn add_state(
        &self,
        sid: usize,
        out: &mut Vec<usize>,
        gen: &mut [usize],
        cur_gen: usize,
        prev_char: Option<char>,
        next_char: Option<char>,
    ) {
        let mut stack = vec![sid];
        while let Some(id) = stack.pop() {
            if gen[id] == cur_gen {
                continue;
            }
            gen[id] = cur_gen;
            match &self.states[id] {
                State::Split(a, b) => {
                    stack.push(*b);
                    stack.push(*a);
                }
                State::Assert(kind, target) => {
                    let ok = match kind {
                        AssertKind::Start => prev_char.is_none(),
                        AssertKind::End => next_char.is_none(),
                        AssertKind::WordBoundary => is_word(prev_char) != is_word(next_char),
                        AssertKind::NotWordBoundary => is_word(prev_char) == is_word(next_char),
                    };
                    if ok {
                        stack.push(*target);
                    }
                }
                State::Match | State::Char(_, _) => {
                    out.push(id);
                }
            }
        }
    }
}

#[inline]
fn is_word(c: Option<char>) -> bool {
    match c {
        Some(ch) => ch.is_ascii_alphanumeric() || ch == '_',
        None => false,
    }
}
