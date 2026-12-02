mod common;

use common::{Authenticator, confirmed, create_user};
use laravel::event;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel_passkeys::events::{PasskeyDeleted, PasskeyRegistered};
use laravel_passkeys::{Passkey, PasskeyAuthenticatable, actions};
use serde_json::{Value, json};

/// Registers the authenticator's passkey for the user through the routes, as the JS client does.
async fn register(app: &Application, user: &common::User, authenticator: &mut Authenticator, name: &str) -> Value {
    let options = app
        .get("/user/passkeys/options")
        .header("accept", "application/json")
        .acting_as(user)
        .with_session(confirmed())
        .await;
    options.assert_ok();

    let credential = authenticator.register(&options.json()["options"]);
    let mut serialized = String::new();
    options.assert_session_where("passkey.registration_options", |value: String| {
        serialized = value;
        true
    });

    let response = app
        .post("/user/passkeys")
        .acting_as(user)
        .with_session(confirmed())
        .with_session(json!({ "passkey": { "registration_options": serialized } }))
        .json(json!({ "name": name, "credential": credential }))
        .await;

    response.json()
}

#[laravel::test(app = common::create_app)]
async fn registration_options_are_returned_for_the_authenticated_user(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;

    let response = app
        .get("/user/passkeys/options")
        .header("accept", "application/json")
        .acting_as(&user)
        .with_session(confirmed())
        .await;

    response
        .assert_ok()
        .assert_json(json!({
            "options": {
                "rp": { "id": "localhost", "name": "localhost" },
                "user": { "name": "test@example.com", "displayName": "Test User" },
                "timeout": 60000,
                "attestation": "none",
                "excludeCredentials": [],
                "pubKeyCredParams": [
                    { "type": "public-key", "alg": -7 },
                    { "type": "public-key", "alg": -257 },
                ],
                "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
            }
        }))
        .assert_session_present("passkey.registration_options");

    let options = &response.json()["options"];
    assert!(options["challenge"].is_string());
    assert!(
        options["authenticatorSelection"]
            .get("authenticatorAttachment")
            .is_none()
    );
    assert_eq!(
        options["user"]["id"],
        common::encode(user.passkey_user_handle().as_bytes())
    );

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn registration_requires_authentication(app: Application) {
    app.get("/user/passkeys/options")
        .header("accept", "application/json")
        .await
        .assert_status(401);

    app.post("/user/passkeys")
        .json(json!({ "name": "My Passkey", "credential": { "id": "x", "rawId": "x", "type": "public-key", "response": { "a": 1 } } }))
        .await
        .assert_status(401);

    app.delete("/user/passkeys/1")
        .header("accept", "application/json")
        .await
        .assert_status(401);
}

#[laravel::test(app = common::create_app)]
async fn registration_requires_a_password_confirmation(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;

    app.get("/user/passkeys/options")
        .header("accept", "application/json")
        .acting_as(&user)
        .await
        .assert_status(423)
        .assert_json(json!({ "message": "Password confirmation required." }));

    app.get("/user/passkeys/options")
        .acting_as(&user)
        .await
        .assert_redirect_to("http://localhost/confirm-password");

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_passkey_is_registered(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;
    let events = event::fake();
    let mut authenticator = Authenticator::new(1);

    let body = register(&app, &user, &mut authenticator, "My MacBook").await;

    let passkey = Passkey::query().first().await?.expect("a passkey");
    assert_eq!(
        body,
        json!({ "status": "passkey-registered", "id": passkey.id.to_string(), "name": "My MacBook" })
    );
    assert_eq!(passkey.user_id, user.id);
    assert_eq!(passkey.name, "My MacBook");
    assert_eq!(passkey.credential_id, authenticator.id());
    assert_eq!(passkey.credential["aaguid"], "fbfc3007-154e-4ecc-8c0b-6e020557d7bd");
    assert_eq!(passkey.authenticator(), Some("Apple Passwords"));
    assert_eq!(passkey.to_array(false)["authenticator"], "Apple Passwords");
    assert!(user.has_passkeys_enabled().await?);

    events.assert_dispatched_where::<PasskeyRegistered<common::User>>(|event| {
        event.user.id == user.id && event.passkey.id == passkey.id
    });

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn existing_passkeys_are_excluded_from_new_registrations(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&app, &user, &mut authenticator, "My MacBook").await;

    let options = actions::generate_registration_options(&user).await?;

    assert_eq!(
        options.to_browser()["excludeCredentials"],
        json!([{ "type": "public-key", "id": authenticator.id() }])
    );

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_credential_registered_by_another_user_is_refused(app: Application) -> laravel::Result<()> {
    let taylor = create_user("Taylor", "taylor@example.com").await?;
    let abigail = create_user("Abigail", "abigail@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&app, &taylor, &mut authenticator, "Shared key").await;

    let body = register(&app, &abigail, &mut authenticator, "Shared key").await;

    assert_eq!(
        body["errors"]["credential"],
        json!(["Unable to register this passkey."])
    );
    assert_eq!(Passkey::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn an_invalid_attestation_is_a_validation_error(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;
    let options = actions::generate_registration_options(&user).await?;
    let mut credential = Authenticator::new(1).register(options.to_browser());
    // Another origin...
    credential["response"]["clientDataJSON"] = common::encode(
        json!({ "type": "webauthn.create", "challenge": options.to_browser()["challenge"], "origin": "https://evil.example" })
            .to_string()
            .as_bytes(),
    )
    .into();

    app.post("/user/passkeys")
        .acting_as(&user)
        .with_session(confirmed())
        .with_session(json!({ "passkey": { "registration_options": options.to_json()? } }))
        .json(json!({ "name": "My Passkey", "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("credential", "Unable to register passkey. Please try again.")]);

    assert_eq!(Passkey::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn storing_without_registration_options_is_a_validation_error(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;

    app.post("/user/passkeys")
        .acting_as(&user)
        .with_session(confirmed())
        .json(json!({
            "name": "My Passkey",
            "credential": { "id": "dGVzdC1pZA", "rawId": "dGVzdC1pZA", "type": "public-key", "response": { "test": "response" } },
        }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("credential", "Invalid credential format.")]);

    let options = actions::generate_registration_options(&user).await?;
    let credential = Authenticator::new(1).register(options.to_browser());

    app.post("/user/passkeys")
        .acting_as(&user)
        .with_session(confirmed())
        .json(json!({ "name": "My Passkey", "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("credential", "Passkey registration session expired. Please try again.")]);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn the_registration_input_is_validated(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;

    app.post("/user/passkeys")
        .acting_as(&user)
        .with_session(confirmed())
        .json(json!({ "credential": { "id": "a", "rawId": 1, "type": "password", "response": [] } }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[
            ("name", "The name field is required."),
            ("credential.rawId", "The credential.rawId field must be a string."),
            ("credential.type", "The selected credential.type is invalid."),
            ("credential.response", "The credential.response field is required."),
        ]);

    app.post("/user/passkeys")
        .acting_as(&user)
        .with_session(confirmed())
        .json(json!({ "name": "x".repeat(256) }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[
            ("name", "The name field must not be greater than 255 characters."),
            ("credential", "The credential field is required."),
        ]);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_passkey_is_deleted(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;
    let passkey = create!(Passkey {
        user_id: user.id,
        name: "Test Passkey",
        credential_id: "dGVzdC1jcmVkZW50aWFsLWlk",
        credential: json!({ "publicKey": "test" }),
    })
    .await?;
    let events = event::fake();

    app.delete(format!("/user/passkeys/{}", passkey.id))
        .header("accept", "application/json")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_ok()
        .assert_json(json!({ "status": "passkey-deleted" }));

    assert!(Passkey::find(passkey.id).await?.is_none());
    events.assert_dispatched_where::<PasskeyDeleted<common::User>>(|event| event.passkey.id == passkey.id);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn deleting_needs_the_owner_and_a_password_confirmation(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;
    let other = create_user("Other User", "other@example.com").await?;
    let passkey = create!(Passkey {
        user_id: user.id,
        name: "Test Passkey",
        credential_id: "dGVzdC1jcmVkZW50aWFsLWlk",
        credential: json!({ "publicKey": "test" }),
    })
    .await?;

    app.delete(format!("/user/passkeys/{}", passkey.id))
        .header("accept", "application/json")
        .acting_as(&other)
        .with_session(confirmed())
        .await
        .assert_status(403);

    app.delete(format!("/user/passkeys/{}", passkey.id))
        .header("accept", "application/json")
        .acting_as(&user)
        .await
        .assert_status(423)
        .assert_json(json!({ "message": "Password confirmation required." }));

    assert!(Passkey::find(passkey.id).await?.is_some());

    app.delete("/user/passkeys/999")
        .header("accept", "application/json")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_status(404);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_browser_is_redirected_back_after_deleting(app: Application) -> laravel::Result<()> {
    let user = create_user("Test User", "test@example.com").await?;
    let passkey = create!(Passkey {
        user_id: user.id,
        name: "Test Passkey",
        credential_id: "dGVzdC1jcmVkZW50aWFsLWlk",
        credential: json!({}),
    })
    .await?;

    app.delete(format!("/user/passkeys/{}", passkey.id))
        .from("/settings/security")
        .acting_as(&user)
        .with_session(confirmed())
        .await
        .assert_redirect_to("http://localhost/settings/security")
        .assert_session_has("status", "passkey-deleted");

    Ok(())
}
