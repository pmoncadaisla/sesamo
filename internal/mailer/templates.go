package mailer

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"
)

// cardTmpl is the shared card layout: light background, white card with the
// Sésamo header (orange mark + lowercase wordmark, ODS square design: no
// border radius, orange button with black bold text), content area, optional
// button and an automatic-message footer. All styles are inline for
// email-client compatibility (the door mark is a plain orange square: SVG is
// unreliable in email clients).
var cardTmpl = template.Must(template.New("card").Parse(`<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>{{.Title}}</title>
</head>
<body style="margin:0;padding:0;background-color:#f6f6f6;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f6f6f6;padding:32px 12px;">
<tr><td align="center">
<table role="presentation" width="520" cellpadding="0" cellspacing="0" style="max-width:520px;width:100%;background-color:#ffffff;border:1px solid #dddddd;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;">
<tr><td style="padding:20px 32px;border-bottom:1px solid #dddddd;">
<span style="display:inline-block;width:16px;height:16px;background-color:#ff7900;vertical-align:-2px;"></span>&nbsp;<span style="font-size:20px;font-weight:bold;color:#000000;letter-spacing:-0.02em;">s&eacute;samo</span>
</td></tr>
<tr><td style="padding:28px 32px;color:#333333;font-size:15px;line-height:1.6;">
{{.Body}}
{{if .ButtonURL}}<p style="text-align:center;margin:28px 0 8px;">
<a href="{{.ButtonURL}}" style="display:inline-block;background-color:#ff7900;color:#000000;font-weight:bold;text-decoration:none;padding:12px 28px;">{{.ButtonLabel}}</a>
</p>{{end}}
</td></tr>
<tr><td style="padding:16px 32px;border-top:1px solid #dddddd;color:#999999;font-size:12px;text-align:center;">
Este es un mensaje autom&aacute;tico de S&eacute;samo, un producto de Orange Espa&ntilde;a. No respondas a este correo.
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
`))

type cardData struct {
	Title       string
	Body        template.HTML
	ButtonURL   string
	ButtonLabel string
}

// welcomeBody greets a just-created account (first SSO sign-in). It is static
// HTML (no template data), but kept as a template for symmetry with the rest.
var welcomeBody = template.Must(template.New("welcome").Parse(
	`<p>Hola,</p>
<p>Tu cuenta de S&eacute;samo se acaba de crear con tu inicio de sesi&oacute;n de Google. Ya tienes tu caja fuerte personal para guardar contrase&ntilde;as, notas y m&aacute;s.</p>
<p>S&eacute;samo es un gestor de contrase&ntilde;as de conocimiento cero: todo se cifra en tu dispositivo con una <strong>contrase&ntilde;a maestra</strong> que solo t&uacute; conoces y que crear&aacute;s al entrar por primera vez. Guarda bien la <strong>clave de recuperaci&oacute;n</strong> que te daremos entonces: sin ella y sin tu contrase&ntilde;a maestra, nadie &mdash; ni siquiera nosotros &mdash; puede descifrar tus datos.</p>
<p>Si no has sido t&uacute;, puedes ignorar este correo: sin tu inicio de sesi&oacute;n de Google la cuenta no puede usarse.</p>`))

var inviteMemberBody = template.Must(template.New("invite_member").Parse(
	`<p>Hola,</p>
<p><strong>{{.Actor}}</strong> te ha a&ntilde;adido al equipo <strong>{{.Team}}</strong> en S&eacute;samo con el rol de <strong>{{.Role}}</strong>.</p>
<p>Ya puedes acceder a las contrase&ntilde;as compartidas con el equipo.</p>`))

var inviteAdminsBody = template.Must(template.New("invite_admins").Parse(
	`<p>Hola,</p>
<p><strong>{{.Actor}}</strong> ha a&ntilde;adido a <strong>{{.Member}}</strong> al equipo <strong>{{.Team}}</strong> con el rol de <strong>{{.Role}}</strong>.</p>
<p>Recibes este aviso por ser administrador del equipo.</p>`))

var promoteAdminsBody = template.Must(template.New("promote_admins").Parse(
	`<p>Hola,</p>
<p><strong>{{.Member}}</strong> ha sido ascendido a administrador del equipo <strong>{{.Team}}</strong> por <strong>{{.Actor}}</strong>.</p>`))

func renderBody(t *template.Template, data any) (template.HTML, error) {
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("rendering email body: %w", err)
	}
	return template.HTML(buf.String()), nil
}

func renderCard(d cardData) (string, error) {
	var buf bytes.Buffer
	if err := cardTmpl.Execute(&buf, d); err != nil {
		return "", fmt.Errorf("rendering email card: %w", err)
	}
	return buf.String(), nil
}

// renderTextCard builds the plain-text alternative of the card layout.
// Sending multipart (html+text) instead of HTML-only lowers the spam score.
func renderTextCard(body, buttonURL, buttonLabel string) string {
	var b strings.Builder
	b.WriteString("Sésamo\n\n")
	b.WriteString(body)
	if buttonURL != "" {
		b.WriteString(fmt.Sprintf("\n%s: %s\n", buttonLabel, buttonURL))
	}
	b.WriteString("\n--\nEste es un mensaje automático de Sésamo, un producto de Orange España. No respondas a este correo.\n")
	return b.String()
}

// RenderWelcome builds the email sent when an account is created on first
// SSO sign-in. baseURL, when non-empty, adds a button linking to the app.
func RenderWelcome(baseURL string) (subject, html, text string, err error) {
	subject = "Te damos la bienvenida a Sésamo"
	body, err := renderBody(welcomeBody, nil)
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body, ButtonURL: baseURL, ButtonLabel: "Abrir Sésamo"})
	if err != nil {
		return "", "", "", err
	}
	text = renderTextCard(
		"Hola,\n\nTu cuenta de Sésamo se acaba de crear con tu inicio de sesión de Google. Ya tienes tu caja fuerte personal para guardar contraseñas, notas y más.\n\nSésamo es un gestor de contraseñas de conocimiento cero: todo se cifra en tu dispositivo con una contraseña maestra que solo tú conoces y que crearás al entrar por primera vez. Guarda bien la clave de recuperación que te daremos entonces: sin ella y sin tu contraseña maestra, nadie — ni siquiera nosotros — puede descifrar tus datos.\n\nSi no has sido tú, puedes ignorar este correo: sin tu inicio de sesión de Google la cuenta no puede usarse.\n",
		baseURL, "Abrir Sésamo")
	return subject, html, text, nil
}

// RenderInviteMember builds the email sent to a user added to a team.
// baseURL, when non-empty, adds a button linking to the app.
func RenderInviteMember(team, actor, role, baseURL string) (subject, html, text string, err error) {
	subject = fmt.Sprintf("Te han añadido al equipo %s en Sésamo", team)
	body, err := renderBody(inviteMemberBody, map[string]string{"Team": team, "Actor": actor, "Role": role})
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body, ButtonURL: baseURL, ButtonLabel: "Abrir Sésamo"})
	if err != nil {
		return "", "", "", err
	}
	text = renderTextCard(fmt.Sprintf(
		"Hola,\n\n%s te ha añadido al equipo %s en Sésamo con el rol de %s.\n\nYa puedes acceder a las contraseñas compartidas con el equipo.\n",
		actor, team, role), baseURL, "Abrir Sésamo")
	return subject, html, text, nil
}

// RenderInviteAdmins builds the email sent to team admins when a member is added.
func RenderInviteAdmins(team, actor, member, role string) (subject, html, text string, err error) {
	subject = fmt.Sprintf("Nuevo miembro en el equipo %s", team)
	body, err := renderBody(inviteAdminsBody, map[string]string{"Team": team, "Actor": actor, "Member": member, "Role": role})
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body})
	if err != nil {
		return "", "", "", err
	}
	text = renderTextCard(fmt.Sprintf(
		"Hola,\n\n%s ha añadido a %s al equipo %s con el rol de %s.\n\nRecibes este aviso por ser administrador del equipo.\n",
		actor, member, team, role), "", "")
	return subject, html, text, nil
}

// RenderPromoteAdmins builds the email sent to team admins and the promoted
// user when a member is promoted to admin.
func RenderPromoteAdmins(team, actor, member string) (subject, html, text string, err error) {
	subject = fmt.Sprintf("%s ahora es administrador de %s", member, team)
	body, err := renderBody(promoteAdminsBody, map[string]string{"Team": team, "Actor": actor, "Member": member})
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body})
	if err != nil {
		return "", "", "", err
	}
	text = renderTextCard(fmt.Sprintf(
		"Hola,\n\n%s ha sido ascendido a administrador del equipo %s por %s.\n",
		member, team, actor), "", "")
	return subject, html, text, nil
}

var accountResetBody = template.Must(template.New("account_reset").Parse(
	`<p>Hola,</p>
<p>Tu cuenta de S&eacute;samo se ha reseteado{{if .Actor}} a petici&oacute;n de <strong>{{.Actor}}</strong>, confirmada por ti desde el enlace que te enviamos{{else}} desde tu propia sesi&oacute;n{{end}}. Al no disponer de tu contrase&ntilde;a maestra ni de tu clave de recuperaci&oacute;n, tus <strong>cajas fuertes personales se han eliminado</strong>: estaban cifradas con una clave que nadie m&aacute;s ten&iacute;a, tampoco nosotros.</p>
<p>Las cajas fuertes compartidas con tus equipos se conservan. Un administrador de cada equipo te las volver&aacute; a compartir la pr&oacute;xima vez que abra el equipo en S&eacute;samo.</p>
<p>Las passkeys y los dispositivos vinculados a la cuenta han dejado de funcionar. La pr&oacute;xima vez que entres crear&aacute;s una nueva contrase&ntilde;a maestra y recibir&aacute;s una nueva clave de recuperaci&oacute;n.</p>
<p><strong>Si no has sido t&uacute;</strong>, contacta cuanto antes con un administrador de S&eacute;samo.</p>`))

var accountResetAdminsBody = template.Must(template.New("account_reset_admins").Parse(
	`<p>Hola,</p>
<p><strong>{{.Member}}</strong>, miembro de tu equipo <strong>{{.Team}}</strong>, ha reseteado su cuenta de S&eacute;samo{{if .Actor}} (reset solicitado por {{.Actor}}){{end}}. Ha perdido el acceso a las cajas fuertes del equipo.</p>
<p>Lo recuperar&aacute; autom&aacute;ticamente la pr&oacute;xima vez que un administrador del equipo abra S&eacute;samo: la app volver&aacute; a compartirle las cajas fuertes con su nueva clave.</p>
<p>Si el reset no te cuadra, comprueba con esa persona antes de abrir el equipo y, en caso de duda, ret&iacute;rala del equipo.</p>`))

// RenderAccountReset builds the email sent to the owner of a reset account.
// actor is the admin who did it, or "" when the user reset it themselves.
// baseURL, when non-empty, adds a button linking to the app.
func RenderAccountReset(actor, baseURL string) (subject, html, text string, err error) {
	subject = "Tu cuenta de Sésamo se ha reseteado"
	body, err := renderBody(accountResetBody, map[string]string{"Actor": actor})
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body, ButtonURL: baseURL, ButtonLabel: "Abrir Sésamo"})
	if err != nil {
		return "", "", "", err
	}
	who := "desde tu propia sesión"
	if actor != "" {
		who = "a petición de " + actor + ", confirmada por ti desde el enlace que te enviamos"
	}
	text = renderTextCard(fmt.Sprintf(
		"Hola,\n\nTu cuenta de Sésamo se ha reseteado %s. Al no disponer de tu contraseña maestra ni de tu clave de recuperación, tus cajas fuertes personales se han eliminado: estaban cifradas con una clave que nadie más tenía, tampoco nosotros.\n\nLas cajas fuertes compartidas con tus equipos se conservan. Un administrador de cada equipo te las volverá a compartir la próxima vez que abra el equipo en Sésamo.\n\nLas passkeys y los dispositivos vinculados a la cuenta han dejado de funcionar. La próxima vez que entres crearás una nueva contraseña maestra y recibirás una nueva clave de recuperación.\n\nSi no has sido tú, contacta cuanto antes con un administrador de Sésamo.\n",
		who), baseURL, "Abrir Sésamo")
	return subject, html, text, nil
}

// RenderAccountResetAdmins builds the email sent to the admins of every team
// the reset user belongs to. actor is "" for a self-service reset.
func RenderAccountResetAdmins(team, member, actor string) (subject, html, text string, err error) {
	subject = fmt.Sprintf("%s ha reseteado su cuenta (equipo %s)", member, team)
	body, err := renderBody(accountResetAdminsBody, map[string]string{"Team": team, "Member": member, "Actor": actor})
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body})
	if err != nil {
		return "", "", "", err
	}
	by := ""
	if actor != "" {
		by = " (reset solicitado por " + actor + ")"
	}
	text = renderTextCard(fmt.Sprintf(
		"Hola,\n\n%s, miembro de tu equipo %s, ha reseteado su cuenta de Sésamo%s. Ha perdido el acceso a las cajas fuertes del equipo.\n\nLo recuperará automáticamente la próxima vez que un administrador del equipo abra Sésamo: la app volverá a compartirle las cajas fuertes con su nueva clave.\n\nSi el reset no te cuadra, comprueba con esa persona antes de abrir el equipo y, en caso de duda, retírala del equipo.\n",
		member, team, by), "", "")
	return subject, html, text, nil
}

var resetRequestBody = template.Must(template.New("reset_request").Parse(
	`<p>Hola,</p>
<p><strong>{{.Actor}}</strong>, administrador de S&eacute;samo, ha solicitado resetear tu cuenta porque no puedes acceder a ella. Nadie puede hacerlo por ti: el reset solo se ejecuta si lo confirmas desde el bot&oacute;n de abajo.</p>
<p>Al confirmar, <strong>tus cajas fuertes personales se eliminar&aacute;n para siempre</strong>: est&aacute;n cifradas con una clave que solo t&uacute; ten&iacute;as. Las cajas fuertes compartidas con tus equipos se conservan y se te volver&aacute;n a compartir. Despu&eacute;s crear&aacute;s una nueva contrase&ntilde;a maestra.</p>
<p>Si todav&iacute;a tienes tu contrase&ntilde;a maestra o tu clave de recuperaci&oacute;n, <strong>no confirmes</strong>: entra con normalidad o usa la clave de recuperaci&oacute;n y no perder&aacute;s nada.</p>
<p>El enlace caduca en {{.Hours}} horas. Si no has pedido este reset, ignora este correo: sin tu confirmaci&oacute;n no pasa nada.</p>`))

// RenderResetRequest builds the email an admin triggers: it carries the
// one-time confirmation link the user must follow to execute the reset.
func RenderResetRequest(actor, link string, hours int) (subject, html, text string, err error) {
	subject = "Confirma el reset de tu cuenta de Sésamo"
	body, err := renderBody(resetRequestBody, map[string]any{"Actor": actor, "Hours": hours})
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body, ButtonURL: link, ButtonLabel: "Resetear mi cuenta"})
	if err != nil {
		return "", "", "", err
	}
	text = renderTextCard(fmt.Sprintf(
		"Hola,\n\n%s, administrador de Sésamo, ha solicitado resetear tu cuenta porque no puedes acceder a ella. Nadie puede hacerlo por ti: el reset solo se ejecuta si lo confirmas desde el enlace de abajo.\n\nAl confirmar, tus cajas fuertes personales se eliminarán para siempre: están cifradas con una clave que solo tú tenías. Las cajas fuertes compartidas con tus equipos se conservan y se te volverán a compartir. Después crearás una nueva contraseña maestra.\n\nSi todavía tienes tu contraseña maestra o tu clave de recuperación, no confirmes: entra con normalidad o usa la clave de recuperación y no perderás nada.\n\nEl enlace caduca en %d horas. Si no has pedido este reset, ignora este correo: sin tu confirmación no pasa nada.\n",
		actor, hours), link, "Resetear mi cuenta")
	return subject, html, text, nil
}

var invitationBody = template.Must(template.New("invitation").Parse(
	`<p>Hola,</p>
<p><strong>{{.Actor}}</strong> te ha invitado a S&eacute;samo, el gestor de contrase&ntilde;as de Orange Espa&ntilde;a. Ya puedes entrar con tu cuenta corporativa: la primera vez crear&aacute;s una <strong>contrase&ntilde;a maestra</strong> que solo t&uacute; conoces y recibir&aacute;s una <strong>clave de recuperaci&oacute;n</strong>. Gu&aacute;rdala bien: sin ella y sin tu contrase&ntilde;a maestra nadie, ni siquiera nosotros, puede descifrar tus datos.</p>
<p>Si no esperabas esta invitaci&oacute;n, puedes ignorar este correo.</p>`))

// RenderInvitation builds the email an admin sends when inviting someone to
// the instance. baseURL, when non-empty, adds a button linking to the app.
func RenderInvitation(actor, baseURL string) (subject, html, text string, err error) {
	subject = fmt.Sprintf("%s te ha invitado a Sésamo", actor)
	body, err := renderBody(invitationBody, map[string]string{"Actor": actor})
	if err != nil {
		return "", "", "", err
	}
	html, err = renderCard(cardData{Title: subject, Body: body, ButtonURL: baseURL, ButtonLabel: "Entrar en Sésamo"})
	if err != nil {
		return "", "", "", err
	}
	text = renderTextCard(fmt.Sprintf(
		"Hola,\n\n%s te ha invitado a Sésamo, el gestor de contraseñas de Orange España. Ya puedes entrar con tu cuenta corporativa: la primera vez crearás una contraseña maestra que solo tú conoces y recibirás una clave de recuperación. Guárdala bien: sin ella y sin tu contraseña maestra nadie, ni siquiera nosotros, puede descifrar tus datos.\n\nSi no esperabas esta invitación, puedes ignorar este correo.\n",
		actor), baseURL, "Entrar en Sésamo")
	return subject, html, text, nil
}
