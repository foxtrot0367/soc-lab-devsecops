"""Pantalla de login."""


async def test_login_password_field_has_an_accessible_show_hide_toggle(web):
    page = (await web.get("/login")).text

    assert 'id="toggle-password"' in page and 'aria-label="Mostrar contraseña"' in page
    assert 'type="password"' in page  # arranca oculta


async def test_login_shows_the_centered_logo_and_serves_it(web):
    page = await web.get("/login")
    assert 'src="/acma-mesa-de-ayuda-logo.svg"' in page.text
    assert 'class="login-logo"' in page.text
    logo = await web.get("/acma-mesa-de-ayuda-logo.svg")
    assert logo.status_code == 200
    assert "svg" in logo.headers["content-type"]


async def test_login_has_no_text_title_only_the_logo(web):
    page = (await web.get("/login")).text
    assert "SISTEMA DE TICKETS" not in page
    assert "login-logo" in page


async def test_login_has_no_subtitle(web):
    assert "Acceso restringido" not in (await web.get("/login")).text
