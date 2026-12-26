//! Languages. The form has no text. A translation of the look is a document by address; a message
//! is a sentence by code. Both can be sent to a client that has no Rust.
use crate::check::Finding;
use crate::form::Form;
use crate::table::Look;
use crate::tree::Tree;
use crate::vault::place;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// What a translator writes for one address.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Said {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub help: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}
pub type Translation = BTreeMap<String, Said>;
/// The look in another language, and what is missing or says something about nobody.
pub fn translate(look: &Look, said: &Translation) -> (Look, Vec<String>) {
    let mut out = look.clone();
    let mut open: Vec<String> = said
        .keys()
        .filter(|a| !look.contains_key(*a))
        .map(|a| format!("nobody is at {a}"))
        .collect();
    for (at, e) in &mut out {
        let one = said.get(at).cloned().unwrap_or_default();
        let mut put =
            |to: &mut String, new: String, what: &str| match (to.is_empty(), new.is_empty()) {
                (false, true) => open.push(format!("{at} {what}")),
                (_, false) => *to = new,
                _ => {}
            };
        put(&mut e.label, one.label, "label");
        put(&mut e.help, one.help, "help");
        for (k, text) in &mut e.options {
            put(text, one.options.get(k).cloned().unwrap_or_default(), k)
        }
    }
    (out, open)
}
/// code -> sentence. `{max}` is a parameter, `{here}` the label of the place, `{max#a|b|c}` a word
/// in the number that this language wants (1, 2 to 4, 5 and more; English uses the first and last).
pub struct Messages {
    pub lang: &'static str,
    by: BTreeMap<String, String>,
}
const CORE: &[(&str, &str, &str)] = &[
    (
        "required",
        "{here}: an answer is needed",
        "{here}: нужен ответ",
    ),
    (
        "wrong_kind",
        "{here}: this is another kind of value ({want} is wanted)",
        "{here}: значение другого вида (нужно: {want})",
    ),
    (
        "not_an_option",
        "{here}: there is no such option",
        "{here}: такого варианта нет",
    ),
    (
        "unknown_field",
        "There is no field with this name. Did you mean {near}?",
        "Поля с таким именем нет. Может быть, {near}?",
    ),
    (
        "range",
        "{here}: from {min} to {max}",
        "{here}: от {min} до {max}",
    ),
    (
        "length",
        "{here}: from {min} to {max} {max#entry|entries|entries}",
        "{here}: от {min} до {max} {max#элемента|элементов|элементов}",
    ),
    (
        "pattern",
        "{here}: it has another form than expected",
        "{here}: не подходит по виду",
    ),
    (
        "unique",
        "{here}: row {row} says the same as another one",
        "{here}: строка {row} повторяет другую",
    ),
    (
        "ordered",
        "{fields}: they must not go back",
        "{fields}: по порядку, не убывая",
    ),
    (
        "exactly_one",
        "Exactly one of {fields} is needed",
        "Нужно ровно одно из: {fields}",
    ),
    (
        "duration",
        "{here}: a time like {like}",
        "{here}: длительность, например {like}",
    ),
    (
        "date",
        "{here}: a day like {like}",
        "{here}: день, например {like}",
    ),
    (
        "instant",
        "{here}: a moment like {like}",
        "{here}: момент времени, например {like}",
    ),
    (
        "decimal",
        "{here}: an exact number like {like}",
        "{here}: точное число, например {like}",
    ),
    (
        "file_kind",
        "{here}: this file cannot be used here ({accept})",
        "{here}: файл не подходит (можно: {accept})",
    ),
    (
        "file_size",
        "{here}: at most {max} {max#byte|bytes|bytes}",
        "{here}: не больше {max} {max#байта|байт|байт}",
    ),
    (
        "no_expression",
        "{here}: an expression cannot stand here",
        "{here}: здесь нельзя выражение",
    ),
    (
        "template_is_text",
        "{here}: a template gives a text",
        "{here}: шаблон даёт только текст",
    ),
    (
        "wrong_in_every_alternative",
        "{here}: whatever is chosen, this is wrong",
        "{here}: при любом выборе это неверно",
    ),
    (
        "cannot_check",
        "{here}: the check {id} is not installed",
        "{here}: проверка {id} не установлена",
    ),
    (
        "shape_not_known",
        "{here}: the columns are not known any more, load them again",
        "{here}: столбцы неизвестны, загрузите их снова",
    ),
    (
        "no_result",
        "{here}: the expression gave nothing",
        "{here}: выражение ничего не дало",
    ),
    (
        "result_does_not_move",
        "{here}: the old expression answers another question",
        "{here}: старое выражение отвечает на другой вопрос",
    ),
    (
        "nothing_from_outside",
        "{here}: only a value written here, nothing from outside",
        "{here}: только значение, записанное здесь; ничего извне",
    ),
    (
        "at_least_one",
        "At least one of {fields} is needed",
        "Нужно хотя бы одно из: {fields}",
    ),
    (
        "at_most_one",
        "At most one of {fields} may be answered",
        "Можно заполнить не больше одного из: {fields}",
    ),
    (
        "format",
        "{here}: this is no {is}, expected something like {like}",
        "{here}: это не {is}, нужно что-то вроде {like}",
    ),
    (
        "max_bytes",
        "{here}: at most {max} {max#byte|bytes|bytes}",
        "{here}: не больше {max} {max#байта|байт|байт}",
    ),
    (
        "reads_what_it_does_not_name",
        "{here}: the check {id} reads {reads} and does not say so",
        "{here}: проверка {id} читает {reads}, но не говорит об этом",
    ),
    (
        "not_a_file",
        "{here}: this is no file: {why}",
        "{here}: это не файл: {why}",
    ),
    (
        "file_too_large_here",
        "{here}: at most {max} bytes can stand here, give a link",
        "{here}: здесь помещается не больше {max} байт, дайте ссылку",
    ),
    (
        "file_size_lies",
        "{here}: the file has {is} bytes and not {said}",
        "{here}: в файле {is} байт, а не {said}",
    ),
    (
        "file_is_something_else",
        "{here}: the content is not what the name says",
        "{here}: содержимое не то, что обещает имя",
    ),
    (
        "file_behind_a_link",
        "{here}: this is seen when the link is fetched",
        "{here}: это станет ясно, когда файл загрузят по ссылке",
    ),
    (
        "file_not_there",
        "{here}: nothing is behind this link",
        "{here}: по этой ссылке ничего нет",
    ),
    ("too_large", "This is too large", "Слишком большой документ"),
    (
        "too_much_work",
        "Too many choices inside of choices",
        "Слишком много вложенных выборов",
    ),
    (
        "has_no_order",
        "{fields}: they cannot be put in order",
        "{fields}: их нельзя упорядочить",
    ),
    (
        "not_accounted_for",
        "{here}: nobody has looked at this",
        "{here}: это никто не проверил",
    ),
    (
        "key_twice",
        "This key stands twice",
        "Этот ключ стоит дважды",
    ),
    (
        "not_json",
        "Line {line}: this is no JSON",
        "Строка {line}: это не JSON",
    ),
];
impl Messages {
    pub fn english() -> Messages {
        Messages {
            lang: "en",
            by: CORE
                .iter()
                .map(|(c, en, _)| ((*c).into(), (*en).into()))
                .collect(),
        }
    }
    pub fn russian() -> Messages {
        Messages {
            lang: "ru",
            by: CORE
                .iter()
                .map(|(c, _, ru)| ((*c).into(), (*ru).into()))
                .collect(),
        }
    }
    /// A stranger's code, or another sentence for one of the core's.
    pub fn with(mut self, code: &str, text: &str) -> Messages {
        self.by.insert(code.into(), text.into());
        self
    }
    pub fn knows(&self, code: &str) -> bool {
        self.by.contains_key(code)
    }
    /// `look` is already in this language. Without a sentence the code is shown, never nothing.
    pub fn say(&self, form: &Form, look: &Look, doc: &Tree, f: &Finding) -> String {
        let label = |at: &str| {
            look.get(at)
                .map(|e| e.label.clone())
                .filter(|l| !l.is_empty())
        };
        let (address, _) = place(form, doc, &f.path);
        let here = label(&address).unwrap_or_else(|| f.path.clone());
        let Some(text) = self.by.get(&f.code) else {
            return format!("{here}: {}", f.code);
        };
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some((before, after)) = rest.split_once('{') {
            out += before;
            let (name, tail) = after.split_once('}').unwrap_or((after, ""));
            out += &match name.split_once('#') {
                Some((name, words)) => self.number(&f.params[name], words),
                None if name == "here" => here.clone(),
                None if name == "row" => f.params["row"]
                    .as_u64()
                    .map(|n| (n + 1).to_string())
                    .unwrap_or_default(),
                None if name == "fields" => {
                    let one = |a: &Value| {
                        a.as_str()
                            .map(|a| label(&format!("{address}{a}")).unwrap_or(a.into()))
                    };
                    f.params["fields"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(one)
                        .collect::<Vec<_>>()
                        .join(", ")
                }
                None => match &f.params[name] {
                    Value::String(s) => s.clone(),
                    Value::Array(a) => a
                        .iter()
                        .map(|v| v.as_str().unwrap_or("?"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    Value::Null => "…".into(),
                    v => v.to_string(),
                },
            };
            rest = tail
        }
        out + rest
    }
    fn number(&self, n: &Value, words: &str) -> String {
        let w: Vec<&str> = words.split('|').collect();
        let n = n.as_u64().unwrap_or(0);
        let i = match self.lang {
            "ru" if n % 10 == 1 && n % 100 != 11 => 0,
            "ru" if (2..=4).contains(&(n % 10)) && !(12..=14).contains(&(n % 100)) => 1,
            "ru" => 2,
            _ => {
                if n == 1 {
                    0
                } else {
                    2
                }
            }
        };
        w.get(i).copied().unwrap_or_default().into()
    }
}
