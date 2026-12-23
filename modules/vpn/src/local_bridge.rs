//! Minimal entry point for a community process. Uses only authenticated SOCKS5
//! over IPv4 loopback. The upstream URL never goes back to the control channel.
use super::{Config, DialHealth, serve, transport};
use std::sync::{Arc, Mutex};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
pub struct LocalBridge {
    task: JoinHandle<()>,
    cancel: watch::Sender<bool>,
    health: Arc<Mutex<DialHealth>>,
}
impl Drop for LocalBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl LocalBridge {
    pub async fn close(mut self) {
        self.cancel.send_replace(true);
        let _ = (&mut self.task).await;
    }
    pub async fn start(raw: &str, password: &str) -> Result<Self, &'static str> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(
                "Вставьте одну ссылку vless:// с транспортом gRPC, задайте локальный пароль и сохраните настройки.",
            );
        }
        if !raw.starts_with("vless://")
            || raw.len() > 16384
            || raw.chars().any(char::is_control)
            || raw.matches("vless://").count() != 1
        {
            return Err("Нужна одна ссылка vless:// целиком. Ссылка на подписку не подходит.");
        }
        if !(16..=64).contains(&password.len())
            || !password
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(
                "Нужен новый локальный пароль из 16–64 символов. Подойдут латинские буквы, цифры, дефис и подчёркивание.",
            );
        }
        let config = Config::parse(raw).map_err(|why| {
            if why.contains("Vision") {
                "Для gRPC нужен профиль без flow Vision."
            } else if why.contains("REALITY") {
                "Проверьте поля REALITY в исходном профиле, включая sni, pbk и sid. Вариант с pqv пока не поддерживается."
            } else if why.contains("gRPC") {
                "Проверьте параметры gRPC. Нужны REALITY или TLS с проверкой, h2 и режим gun, multi или без mode."
            } else if why.contains("fingerprint") {
                "Указанный в ссылке профиль fp не поддерживается."
            } else {
                "Не удалось прочитать профиль. Проверьте UUID, порт, type=grpc, security, encryption=none и отсутствие повторов параметров."
            }
        })?;
        if config.grpc.is_none() || !config.tls || config.insecure || config.vision {
            return Err(
                "Подходит только VLESS с type=grpc и защитой REALITY или TLS. Проверка сервера обязательна.",
            );
        }
        let tls = transport::tls_config(&config).map_err(|_| "Не удалось настроить TLS.")?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 17883))
            .await
            .map_err(
                |_| "Локальный порт 17883 недоступен. Проверьте, не запущен ли второй экземпляр.",
            )?;
        let (cancel, rx) = watch::channel(false);
        let health = Arc::new(Mutex::new(DialHealth::default()));
        let task = tokio::spawn(serve(
            listener,
            Arc::new(config),
            tls,
            b"bridge".to_vec(),
            password.as_bytes().to_vec(),
            rx,
            health.clone(),
        ));
        Ok(Self {
            task,
            cancel,
            health,
        })
    }

    pub fn status(&self) -> String {
        if self.task.is_finished() {
            return "Локальный сервер остановился. Выключите и включите плагин в панели.".to_owned();
        }
        let Some((at, event)) = self.health.lock().unwrap().last else {
            return "Мост готов на 127.0.0.1:17883. Трафика пока нет. В штатном VPN сохраните socks5://bridge:ПАРОЛЬ@127.0.0.1:17883 со своим локальным паролем и нажмите «Проверка связи → Проверить».".to_owned();
        };
        let details = match event {
            "traffic_ok" => {
                "Через туннель получены данные. Результат по конкретному сервису смотрите в штатном VPN."
            }
            "setup_ok" => "Подключение началось. Жду ответ через туннель.",
            "setup_timeout" => {
                "За 15 секунд сервер не ответил. Проверьте сеть и доступность выбранного сервера."
            }
            "auth_failed" => {
                "Ошибка локального пароля. Проверьте имя bridge и совпадение паролей в двух плагинах."
            }
            "no_reply" => {
                "Данных в ответ не было. Проверьте профиль, имя службы gRPC, режим и доступность сервиса."
            }
            "auth_server" => {
                "Не удалось согласовать защищённое соединение. Проверьте исходный профиль, настройки REALITY и время на Станции."
            }
            "no_h2" => "Сервер не согласовал HTTP/2. Проверьте, что профиль поддерживает gRPC.",
            "tcp_failed" => "Нет связи с VPN-сервером. Проверьте сеть, разрешение его имени и порт.",
            _ => "Не удалось открыть туннель. Проверьте профиль и сеть.",
        };
        format!(
            "{details} Последнее событие {} с назад.",
            at.elapsed().as_secs()
        )
    }
}
