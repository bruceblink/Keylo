//! Platform and organization dictionaries share validation and response formats.

#[path = "dictionary_input.rs"]
mod input;
#[path = "dictionary_query.rs"]
mod query;
#[path = "dictionary_store.rs"]
mod store;
#[path = "dictionary_write.rs"]
mod write;

pub(super) use super::business_write::BusinessScope as DictionaryScope;
pub(super) use input::{valid_code, Dictionary, DictionaryItem};
pub(super) use query::Query;
pub(super) use store::{count, etag, list, load, public_view, replace};
pub(super) use write::{change, ChangeInput};
