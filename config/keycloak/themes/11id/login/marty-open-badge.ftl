<#import "template.ftl" as layout>
<@layout.registrationLayout displayInfo=false displayMessage=true showAnotherWayIfPresent=false; section>
    <#if section = "header">
        ${msg("martyOpenBadgeTitle")}
    <#elseif section = "form">
        <div class="elevenid-badge-challenge">
            <p class="elevenid-context-hint" role="status">
                <#if martyBadgeReady!false>
                    ${msg("martyOpenBadgeReady")}
                <#else>
                    ${msg("martyOpenBadgeHint")}
                </#if>
            </p>
            <#if martyBadgeAuthorizationUri?has_content && martyBadgeQr?has_content>
                <img class="elevenid-badge-qr" src="data:image/png;base64,${martyBadgeQr}"
                     width="256" height="256" alt="${msg('martyOpenBadgeQrAlt')}" />
                <a class="elevenid-badge-wallet-link" href="${martyBadgeAuthorizationUri}" rel="noreferrer">
                    ${msg("martyOpenBadgeOpenWallet")}
                </a>
            </#if>
            <p class="elevenid-badge-expiry">${msg("martyOpenBadgeExpires")}
                <time datetime="${martyBadgeExpiresAt}">${martyBadgeExpiresAt}</time>
            </p>
            <form id="marty-open-badge-form" action="${url.loginAction}" method="post">
                <div class="elevenid-badge-actions">
                    <button class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"
                            type="submit" name="marty_credential_action" value="continue">
                        ${msg("martyOpenBadgeContinue")}
                    </button>
                    <button class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!} ${properties.kcButtonBlockClass!}"
                            type="submit" name="marty_credential_action" value="cancel">
                        ${msg("doCancel")}
                    </button>
                </div>
            </form>
        </div>
    </#if>
</@layout.registrationLayout>
