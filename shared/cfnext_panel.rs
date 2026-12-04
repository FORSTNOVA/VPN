use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Add,
    Remove,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub action: Action,
    address: String,
}

impl Edit {
    pub fn address(&self) -> Result<String, &'static str> {
        let u = url::Url::parse(&self.address).map_err(|_| "面板地址格式错误")?;
        if u.scheme() != "https"
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || u.path().len() < 2
            || u.path()[1..].contains('/')
        {
            return Err("面板地址需要 HTTPS 和单段登录路径");
        }
        Ok(u.to_string())
    }
}
