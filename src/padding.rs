use std::collections::HashMap;
use rand::Rng;
use std::fmt::Write;

pub const CHECK_MARK: i32 = -1;

// Default padding scheme from the Go implementation
pub const DEFAULT_PADDING_SCHEME: &str = "stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

#[derive(Debug, Clone)]
pub struct PaddingFactory {
    scheme: HashMap<String, String>,
    raw_scheme: Vec<u8>,
    pub stop: u32,
    pub md5: String,
}

impl PaddingFactory {
    pub fn new(raw_scheme: &[u8]) -> Option<Self> {
        let scheme_str = String::from_utf8(raw_scheme.to_vec()).ok()?;
        let scheme = parse_string_map(&scheme_str);

        if scheme.is_empty() {
            return None;
        }

        let stop = scheme.get("stop")?.parse::<u32>().ok()?;

        let result = md5::compute(raw_scheme);
        let mut md5_str = String::new();
        for byte in result.iter() {
            write!(&mut md5_str, "{:02x}", byte).unwrap();
        }

        Some(Self {
            scheme,
            raw_scheme: raw_scheme.to_vec(),
            stop,
            md5: md5_str,
        })
    }

    pub fn generate_record_payload_sizes(&self, pkt: u32) -> Vec<i32> {
        let mut pkt_sizes = Vec::new();
        if let Some(s) = self.scheme.get(&pkt.to_string()) {
            let s_ranges: Vec<&str> = s.split(',').collect();
            for s_range in s_ranges {
                if s_range == "c" {
                    pkt_sizes.push(CHECK_MARK);
                } else {
                    let min_max: Vec<&str> = s_range.split('-').collect();
                    if min_max.len() == 2 {
                        if let (Ok(min_val), Ok(max_val)) = (min_max[0].parse::<i64>(), min_max[1].parse::<i64>()) {
                            let min_v = min_val.min(max_val);
                            let max_v = min_val.max(max_val);

                            if min_v <= 0 || max_v <= 0 {
                                continue;
                            }

                            if min_v == max_v {
                                pkt_sizes.push(min_v as i32);
                            } else {
                                let mut rng = rand::rng();
                                let size = rng.random_range(min_v..max_v);
                                pkt_sizes.push(size as i32);
                            }
                        }
                    }
                }
            }
        }
        pkt_sizes
    }

    pub fn get_raw_scheme(&self) -> &[u8] {
        &self.raw_scheme
    }
}

fn parse_string_map(s: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in s.lines() {
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    m
}
