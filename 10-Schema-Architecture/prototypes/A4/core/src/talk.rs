//! Sentences and labels in more than one language. Both are tables beside the form, filed under the place, so a new label is no new form. (Labels beside the form: entrant C.)
use crate::{table::*, walk::{Note, group, lit_json}};
use serde_json::Value;
use std::collections::BTreeMap;

/// One language. `labels` is filed under places (`/receivers/*/?target/mail/address`), `sentences` under codes; `{0}` `{1}` are the ends of a limit, `{all}` the whole argument.
#[derive(Debug, Clone, Default)]
pub struct Talk { pub labels: BTreeMap<String, String>, pub sentences: Vec<(&'static str, &'static str)>, pub nothing: &'static str, pub only_if: &'static str }
pub static EN: &[(&str, &str)] = &[("required", "Please answer this."), ("wrong_kind", "Expected {expected}, got {got}."), ("range", "Between {0} and {1}."), ("length", "Between {0} and {1} characters."), ("items", "Between {0} and {1} entries."), ("pattern", "Does not have the form {all}."), ("unique_by", "Two rows have the same {all}."),
    ("ordered", "{all} must not go down."), ("at_least_one", "Give at least one of {all}."), ("unknown_choice", "Choose one of {all}."), ("unknown_field", "This form has no such field."), ("takes_no_expression", "No expression is allowed here."), ("takes_no_data", "Nothing from other nodes is allowed here."), ("wrong_file", "Give a link, or a file with its name and content."), ("wrong_link", "This is no web address."), ("file_too_large", "Too large to stand in the document; give a link."), ("wrong_size", "The size does not fit the content."), ("secret_for_another", "{all} is another now. Enter the secret again."), ("rule_reads_more", "The rule {all} is broken; tell its author."), ("at_most_one", "Give only one of {all}."), ("max_bytes", "At most {all} bytes."), ("format", "This is no {all}."), ("date", "Write a day such as {all}."), ("instant", "Write a moment with its offset, such as {all}."), ("decimal", "Write a number such as {all}."),
    ("accept", "Only files of type {all}."), ("size", "Between {0} and {1} bytes."), ("secret_elsewhere", "This secret was entered for another field. Enter it again."), ("secret_unknown", "Enter the secret again."), ("secret_twice", "One stored secret cannot stand in two places."), ("no_arm_fits", "Whatever {all} turns out to be, something is missing."), ("too_much_work", "The form is nested too deeply to be checked."), ("cannot_tell", "This server cannot check {all}.")];
pub static RU: &[(&str, &str)] = &[("required", "Ответьте, пожалуйста."), ("wrong_kind", "Здесь нужно другое: {expected}."), ("range", "От {0} до {1}."), ("length", "Длина от {0} до {1}."), ("items", "Записей: от {0} до {1}."), ("pattern", "Не подходит под вид {all}."), ("unique_by", "В двух строках одинаковое поле {all}."),
    ("ordered", "{all}: должны идти по порядку."), ("at_least_one", "Заполните хотя бы одно: {all}."), ("unknown_choice", "Выберите одно из: {all}."), ("unknown_field", "В форме нет такого поля."), ("takes_no_expression", "Здесь нельзя ставить выражение."), ("takes_no_data", "Здесь нельзя брать данные из других узлов."), ("wrong_file", "Дайте ссылку или файл с именем и содержимым."), ("wrong_link", "Это не веб-адрес."), ("file_too_large", "Файл слишком велик для документа; дайте ссылку."), ("wrong_size", "Размер не сходится с содержимым."), ("secret_for_another", "Изменилось: {all}. Введите секрет ещё раз."), ("rule_reads_more", "Правило {all} сломано; скажите автору."), ("at_most_one", "Заполните только одно: {all}."), ("max_bytes", "Не больше {all} байт."), ("format", "Это не {all}."), ("date", "Напишите день, например {all}."), ("instant", "Напишите время со смещением, например {all}."), ("decimal", "Напишите число, например {all}."),
    ("accept", "Подходят только файлы: {all}."), ("size", "Размер от {0} до {1} байт."), ("secret_elsewhere", "Этот секрет вводили для другого поля. Введите его ещё раз."), ("secret_unknown", "Введите секрет ещё раз."), ("secret_twice", "Один сохранённый секрет не может стоять в двух местах."), ("no_arm_fits", "Что бы ни вышло ({all}), чего-то не хватает."), ("too_much_work", "Форма вложена слишком глубоко, её нельзя проверить."), ("cannot_tell", "Этот сервер не может проверить {all}.")];
impl Talk {
    pub fn english() -> Talk { Talk { labels: BTreeMap::new(), sentences: EN.to_vec(), nothing: "no limit", only_if: "only if" } }
    pub fn russian(labels: BTreeMap<String, String>) -> Talk { Talk { labels, sentences: RU.to_vec(), nothing: "без предела", only_if: "только при" } }
    /// A plugin brings the sentences of its own words.
    pub fn with(mut self, more: &[(&'static str, &'static str)]) -> Talk { self.sentences.extend_from_slice(more); self }
    /// `Address: Please answer this.` The label is the person's language, the address stays in the note for the program.
    pub fn say(&self, n: &Note) -> String {
        let label = self.labels.get(&n.place).map_or(n.label.as_str(), String::as_str);
        let text = |v: &Value| match v { Value::String(s) => s.clone(), Value::Null => self.nothing.into(), Value::Array(l) => l.iter().map(|v| v.as_str().map_or_else(|| v.to_string(), Into::into)).collect::<Vec<_>>().join(", "), v => v.to_string() };
        let mut s = self.sentences.iter().rev().find(|x| *x.0 == *n.code).map_or_else(|| format!("{} {}", n.code, text(&n.args)), |x| x.1.to_owned());
        s = s.replace("{all}", &text(&n.args));
        match &n.args { Value::Array(l) => for (i, v) in l.iter().enumerate() { s = s.replace(&format!("{{{i}}}"), &text(v)) }, Value::Object(m) => for (k, v) in m { s = s.replace(&format!("{{{k}}}"), &text(v)) }, _ => {} }
        if let Some(a) = &n.arm { s += &format!(" ({} {a})", self.only_if) }
        if label.is_empty() { s } else { format!("{label}: {s}") }
    }
}
/// Every label with its place: the table a translator fills. Arms of choices stand under their own place.
pub fn labels(s: &Shape) -> BTreeMap<String, String> { let mut out = BTreeMap::new(); walk(s, "", &mut vec![], &mut out); out }
/// What a translation does not have, and what it still has and the form has not.
pub fn untranslated(s: &Shape, t: &Talk) -> (Vec<String>, Vec<String>) { let l = labels(s); (l.keys().filter(|k| !t.labels.contains_key(*k)).cloned().collect(), t.labels.keys().filter(|k| !l.contains_key(*k)).cloned().collect()) }
fn walk(s: &Shape, at: &str, on: &mut Vec<usize>, out: &mut BTreeMap<String, String>) {
    if on.contains(&ptr(s)) { return }
    on.push(ptr(s));
    match s {
        Shape::Record(r) => items(&r.items, at, on, out), Shape::List { of, .. } | Shape::Map { of, .. } => walk(of, &format!("{at}/*"), on, out), Shape::Named { over, .. } => walk(over, at, on, out),
        Shape::Choice { arms, .. } => for a in arms.iter() { let at = format!("{at}/{}", a.key); out.insert(at.clone(), if a.label.is_empty() { a.key.to_string() } else { a.label.to_string() }); items(&a.items, &at, on, out) },
        _ => {}
    }
    on.pop();
}
fn items(l: &[Item], at: &str, on: &mut Vec<usize>, out: &mut BTreeMap<String, String>) {
    for i in l { match i {
        Item::Ask(a) => { let at = format!("{at}/{}", a.key); if let Some(f) = a.facts.iter().find(|f| f.id() == "label") { out.insert(at.clone(), lit_json(&f.arg).as_str().unwrap_or("").into()); } walk(&a.shape, &at, on, out) }
        Item::Cases { rust, shape, .. } => if let Shape::Cases { arms, .. } = &**shape { for a in arms.iter() { let at = if arms.len() == 1 && a.when.is_none() { at.to_owned() } else { format!("{at}/?{}/{}", group(rust), a.key) }; items(&a.items, &at, on, out) } },
    } }
}
