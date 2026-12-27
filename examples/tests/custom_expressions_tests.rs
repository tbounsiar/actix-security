//! Tests of the custom_expressions example: each rule of its README, with a
//! request it accepts and one it refuses.

#[path = "../src/custom_expressions/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

#[actix_web::test]
async fn get_routes_answer_as_documented() {
    let url = support::start(example::run);
    let client = support::browser();

    for (path, username, expected) in [
        ("/tenants/123", "admin", 200),
        ("/tenants/1", "user", 200),
        ("/tenants/2", "user", 403),
        ("/tenants/999/settings", "admin", 200),
        ("/tenants/1/settings", "user", 200),
        ("/tenants/2/settings", "user", 403),
        ("/resources/private-doc", "admin", 200),
        ("/resources/public-doc", "user", 200),
        ("/resources/private-doc", "user", 403),
        ("/products/search?min_price=50", "user", 200),
        ("/products/search?min_price=500", "user", 403),
        ("/products/search?min_price=500", "premium", 200),
    ] {
        let response = client
            .get(format!("{url}{path}"))
            .basic_auth(username, Some(username))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{path} as {username}");
    }

    let response = support::get(&client, format!("{url}/tenants/1")).await;
    assert_eq!(response.status(), 401);
}

#[actix_web::test]
async fn orders_are_checked_on_the_body() {
    let url = support::start(example::run);
    let client = support::browser();

    for path in ["/orders", "/orders/bulk"] {
        for (username, amount, expected) in [
            ("user", 1000, 201),
            ("user", 1001, 403),
            ("admin", 5000, 201),
        ] {
            let response = client
                .post(format!("{url}{path}"))
                .basic_auth(username, Some(username))
                .json(&serde_json::json!({ "amount": amount }))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path} {amount} as {username}");
        }
    }
}
