// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

// Package freemail knows the domains where anybody can have an address, such as gmail.com: that
// somebody there is known says nothing of the others.
package freemail

import "strings"

// Is tells whether anybody can have an address at a domain.
func Is(domain string) bool {
	return domains[strings.ToLower(strings.TrimSuffix(domain, "."))]
}

var domains = map[string]bool{}

func init() {
	for name := range strings.FieldsSeq(list) {
		domains[name] = true
	}
}

// list has the large providers of the world, and of the countries where Misiv is used most.
const list = `
	gmail.com googlemail.com
	outlook.com outlook.be outlook.de outlook.fr outlook.nl outlook.es outlook.it outlook.co.uk
	hotmail.com hotmail.be hotmail.de hotmail.fr hotmail.nl hotmail.es hotmail.it hotmail.co.uk
	live.com live.be live.de live.fr live.nl live.co.uk msn.com passport.com windowslive.com
	yahoo.com yahoo.be yahoo.de yahoo.fr yahoo.nl yahoo.es yahoo.it yahoo.co.uk yahoo.ca yahoo.com.au
	ymail.com rocketmail.com aol.com aol.de aol.fr aim.com verizon.net
	icloud.com me.com mac.com
	proton.me protonmail.com protonmail.ch pm.me tutanota.com tutanota.de tuta.io tuta.com
	fastmail.com fastmail.fm hey.com zoho.com zohomail.com zohomail.eu
	mail.com email.com gmx.com gmx.net gmx.de gmx.at gmx.ch gmx.fr web.de freenet.de t-online.de
	posteo.de posteo.net mailbox.org
	yandex.com yandex.ru ya.ru mail.ru inbox.ru list.ru bk.ru rambler.ru
	qq.com foxmail.com 163.com 126.com yeah.net sina.com sohu.com aliyun.com naver.com daum.net
	rediffmail.com
	orange.fr wanadoo.fr free.fr sfr.fr neuf.fr laposte.net bbox.fr
	libero.it virgilio.it tiscali.it alice.it
	btinternet.com sky.com virginmedia.com talktalk.net
	comcast.net att.net sbcglobal.net bellsouth.net charter.net cox.net
	ziggo.nl home.nl planet.nl hetnet.nl kpnmail.nl kpnplanet.nl xs4all.nl casema.nl chello.nl
	upcmail.nl quicknet.nl telfort.nl tele2.nl online.nl zeelandnet.nl solcon.nl caiway.nl
	hccnet.nl wxs.nl zonnet.nl freeler.nl tiscali.nl versatel.nl kabelfoon.nl delta.nl
	telenet.be skynet.be proximus.be scarlet.be belgacom.net
`
