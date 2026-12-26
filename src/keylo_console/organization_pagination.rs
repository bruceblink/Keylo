//! Validate the product API's bounded, unambiguous page parameters.

use serde::Serialize;

#[derive(Clone, Copy)]
pub(super) struct Page {
    pub number: u32,
    pub size: u32,
}

#[derive(Serialize)]
pub(super) struct Pagination {
    page: u32,
    page_size: u32,
    total: u64,
    pub total_pages: u64,
}

impl Page {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut number = None;
        let mut size = None;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            let (slot, max, field) = match key.as_ref() {
                "page" => (&mut number, 1_000_000, "page"),
                "page_size" => (&mut size, 100, "page_size"),
                _ => return Err("query"),
            };
            if slot.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(field);
            }
            let parsed = value.parse::<u32>().map_err(|_| field)?;
            if !(1..=max).contains(&parsed) {
                return Err(field);
            }
            *slot = Some(parsed);
        }
        Ok(Self {
            number: number.unwrap_or(1),
            size: size.unwrap_or(20),
        })
    }

    pub fn offset(self) -> i64 {
        i64::from(self.number - 1) * i64::from(self.size)
    }

    pub fn pagination(self, total: u64) -> Pagination {
        Pagination {
            page: self.number,
            page_size: self.size,
            total,
            total_pages: total.div_ceil(u64::from(self.size)),
        }
    }
}

#[derive(Serialize)]
pub(super) struct PageResult<T> {
    pub items: Vec<T>,
    pub pagination: Pagination,
}
