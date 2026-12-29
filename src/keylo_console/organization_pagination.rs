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

/// Collect pagination fields from a query that may also contain other filters.
#[derive(Default)]
pub(super) struct PageParameters {
    number: Option<u32>,
    size: Option<u32>,
}

impl PageParameters {
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), &'static str> {
        let (slot, max, field) = match key {
            "page" => (&mut self.number, 1_000_000, "page"),
            "page_size" => (&mut self.size, 100, "page_size"),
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
        Ok(())
    }

    pub fn finish(self) -> Page {
        Page {
            number: self.number.unwrap_or(1),
            size: self.size.unwrap_or(20),
        }
    }
}

impl Page {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut page = PageParameters::default();
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            page.set(&key, &value)?;
        }
        Ok(page.finish())
    }

    pub fn parse_with_status(
        query: Option<&str>,
        values: &[&'static str],
    ) -> Result<(Self, Option<&'static str>), &'static str> {
        let mut page = PageParameters::default();
        let mut status = None;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "page" | "page_size" => page.set(&key, &value)?,
                "status" if status.is_none() => {
                    status = Some(
                        values
                            .iter()
                            .copied()
                            .find(|allowed| *allowed == value.as_ref())
                            .ok_or("status")?,
                    );
                }
                _ => return Err("query"),
            }
        }
        Ok((page.finish(), status))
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
