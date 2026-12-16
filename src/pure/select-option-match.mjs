// SELECTFILL01431 (the owner, 5 Dec 2026: "Make sure we're putting generic, durable, long-term solutions"). ONE rule for
// choosing an option of a dropdown, used by every write into one: the broker's blind fills and the agent's own fill, a
// native <select> and a custom listbox alike. Before it, a <select> was written only when the wanted value EQUALLED an
// option's value attribute ("2028" against an option valued "28" stayed blank), and the agent's own fill took the FIRST
// option whose words contained the value ("US" chose Australia).
//
// The rule, in this order, each step choosing only when exactly one choice answers it; a step that finds two different
// choices stops there as ambiguous. ONE CHOICE (the routing seat's ruling 3, 5 Dec 2026): options that MEAN the same
// thing ("Jul" and "July", "28" and "2028"), and options that share one value AND show the same words: the first is
// chosen, and any of them held afterwards is the choice held (`same`). Ambiguity is options that mean DIFFERENT things for
// the wanted words: "WA" in a list offering Washington and Western Australia, unless the caller says the country
// (settings.country). A SHARED VALUE ALONE IS NOT ONE CHOICE (the attack's F1, 5 Dec): a list keyed by code and grouped
// by country carries value "WA" on Washington and on Western Australia, and they are two choices.
// A LIST OF A KIND THAT LACKS THE MEANING IS ABSENT (ruling 4): where the list itself reads as months (years, countries,
// states) and no option means the wanted one, the answer is absent with `of`: its value attributes and their numbers are
// not asked. A list valued 0-10 and shown as eleven months has no July, whatever is valued "7".
//   1. the option whose visible text is the wanted words (case, width and spacing aside);
//   2. by MEANING: month (1, 01, Jan, January, "01 - January", a locale's month name), year (2028 and 28), country
//      (ISO alpha-2, alpha-3, an English name), US state, Canadian province or Australian state (code, name or the
//      ISO 3166-2 form "AU-WA"; a code two countries share means both until a country says which), phone country code. The
//      meaning is the caller's when it has one (the broker's declared meaning of a vault value; the page field's
//      autocomplete or label), else the option list's own: twelve months, years, countries, states, dial codes. An
//      option says its meaning by its text; only an option whose text says none is read by its value;
//   3. the option whose value attribute is the wanted words;
//   4. the same whole number, leading zeros aside ("05" and "5").
// The agent's own fill has its own word rules (src/browser-page-native-select-choice.mjs: the word set, a counted name,
// a near match confirmed by `pick`); it asks this function for step 2 alone (`steps`), between its exact words and the rest.
// The visible text comes before the value attribute because a person chooses by what is shown: a list valued 0-11 and
// shown as January-December would otherwise take "1" as February.
//
// SELF-CONTAINED ON PURPOSE: no import and no outer name. The page functions that write a dropdown embed this function's
// own source text (matchSelectOption.toString()), and the same function runs in Node. The country codes are ISO 3166-1's
// (iso-codes 4.20.1); English country names are the platform's (Intl.DisplayNames), with the short names ISO and people
// use beside them.
//
// options: [{ value, text, disabled?, key? }] in the list's order (`key`: what makes two rows one choice, where it is
// not the value: a custom list's rows carry no value). Returns { state: 'chosen', index, by, same: [indexes of every
// option that is this same choice] }, { state: 'ambiguous', indexes, by } or { state: 'absent', of? }. Nothing here reads
// a page or a vault, and nothing is kept. settings.country: the country a state belongs to (a code or a name), when known.
// settings.steps: the steps to take, of 'text', 'meaning', 'value', 'number' (all four when not given), or 'exact' alone:
// the option whose value attribute is the wanted string byte for byte (a caller that already holds the option's value);
// with settings.index, the option at that place in the list when it still carries that value (the caller chose it there:
// two options may carry one value). settings.whole: `same` names EVERY option of the list that is the chosen one's same
// choice, not only the ones the step met (a read-back asks whether the option now held is the choice).
// settings.numbers === false (or the meaning 'no-numbers', for a caller that passes only a meaning along): the list is
// never read as months or years by bare numbers alone (a field whose own words name something else: twelve options 1-12
// under "Tickets" are no months); month NAMES and four-digit years still speak.
export function matchSelectOption(options, wanted, meaning = null, settings = {}) {
  // HIDDENMARKS01431 (round 2): `fold` (and `words`, `wordsAll` on it) is only ever compared: the wanted words with the
  // options' texts and values, in the one form for compared text (src/pure/compared-text.mjs). What is written into the
  // page is the option itself (`exact`, `raw`), untouched.
  const fold = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ').trim().toLowerCase();
  // Words only: accents off, "&" as "and", every other mark a space.
  const words = text => fold(text).normalize('NFKD').replace(/[̀-ͯ]/gu, '').replace(/&/gu, ' and ').replace(/[^a-z0-9+]+/gu, ' ').trim();
  // The same, keeping the letters and digits of EVERY script (fix round 2, the verifier's B1): a month's name in Cyrillic,
  // Greek or Chinese is words too. Before, such a name read as nothing, and a list of them fell through to its value
  // attributes: valued 0-11, a card's July was written as August and answered as an exact success.
  // (A Turkish dotless i reads as i: "KASIM" in capitals comes back as "kasim", and its month is "kasım".)
  // (The review's D3: a digit of another script reads as its digit, "٠٧" and "۰۷" as 07: the zeros of the scripts' own
  // decimal digits; ten digits follow each.)
  const DIGIT_ZEROS = [0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x17E0, 0x1810];
  const digits = text => text.replace(/(?![0-9])\p{Nd}/gu, sign => {
    const zero = DIGIT_ZEROS.find(start => sign.codePointAt(0) >= start && sign.codePointAt(0) <= start + 9);
    return zero === undefined ? sign : String(sign.codePointAt(0) - zero);
  });
  // (The second review's NEW-2: a script's own marks are PART of its words. Bengali, Marathi and Thai vowel signs read as
  // spaces made two months one name, "জানু" January and "জুন" June, and a June card was written as January. Only the
  // marks a writer may leave out go: the accents of Latin, Greek and Cyrillic, Hebrew points, Arabic vowel marks.)
  const wordsAll = text => digits(fold(text).normalize('NFKD')).replace(/[\u0300-\u036f\u0591-\u05c7\u064b-\u065f\u0670]/gu, '').replace(/ı/gu, 'i').replace(/&/gu, ' and ').replace(/[^\p{L}\p{M}\p{N}+]+/gu, ' ').trim();
  const every = (Array.isArray(options) ? options : []).slice(0, 2000)
    .map((option, index) => ({ index, value: fold(option?.value), text: fold(option?.text), exact: `${option?.value ?? ''}`, raw: `${option?.key ?? option?.value ?? ''}`, off: option?.disabled === true }));
  const list = every.filter(option => !option.off);
  const want = fold(wanted);
  // Two rows are one choice when they carry one value and show the same words or mean the same thing (sameRow, below).
  const one = (hits, by) => (hits.length === 0 ? null
    : hits.every(hit => sameRow(hit, hits[0])) ? { state: 'chosen', index: hits[0].index, by, same: hits.map(hit => hit.index) }
      : { state: 'ambiguous', indexes: hits.map(hit => hit.index), by });

  // ---- what an option, or the wanted words, mean ----
  // Names that two months share (of the page's own languages, or of the wider table below): they read as neither.
  const clash = new Set();
  let monthNames = null;
  const months = () => {
    if (monthNames) return monthNames;
    monthNames = new Map();
    'january february march april may june july august september october november december'.split(' ').forEach((name, index) => {
      monthNames.set(name, index + 1);
      monthNames.set(name.slice(0, 3), index + 1);
    });
    monthNames.set('sept', 9);
    const own = new Map();
    for (const locale of (Array.isArray(settings?.locales) ? settings.locales : []).filter(item => typeof item === 'string' && item.length <= 35).slice(0, 4)) {
      namesOf(locale, (name, month) => { if (own.has(name) && own.get(name) !== month) clash.add(name); else own.set(name, month); });
    }
    // (The second review's NEW-2: a name two months of the page's own languages share reads as neither.)
    for (const [name, month] of own) if (!clash.has(name) && !monthNames.has(name)) monthNames.set(name, month);
    return monthNames;
  };
  // A locale's month names, long and short, in BOTH forms a list may show: standing alone ("июль", "Ιούλιος") and as a
  // date writes it ("июля", "Ιουλίου"). (The review's D5: with both forms a list of such names reads by its words, where
  // it was read by its value attributes before this round.)
  // Which of the platform's shapes gives which form differs by language (Greek stands alone as "Ιουλίου" and beside a
  // year as "Ιούλιος"), so three are asked: the month alone, beside a day, beside a year. Of a dated shape, less its
  // numbers: all of what is left as one name, and each word of it that the locale writes for ONE month only (a word it
  // writes for several, "de", "d", "г", is its particle and no name).
  // (The third review's NEW-A: asked with `format` alone, as before this round. `formatToParts` of a month with a year
  // ended the whole process on a page declared Scottish Gaelic, a fault of the platform no try can catch.)
  // (The review's D2: the GREGORIAN calendar's names. A locale whose own calendar is another, Persian "fa" or "ar-SA",
  // gave that calendar's month for the date, and its name stood for the wrong month here.)
  const namesOf = (locale, note) => {
    try {
      for (const style of ['long', 'short']) {
        const base = { month: style, timeZone: 'UTC', calendar: 'gregory', numberingSystem: 'latn' };
        const alone = new Intl.DateTimeFormat(locale, base);
        if (alone.resolvedOptions().calendar !== 'gregory') continue;
        for (let month = 0; month < 12; month += 1) {
          const name = wordsAll(alone.format(new Date(Date.UTC(2020, month, 15))));
          if (name && !/\d/u.test(name)) note(name, month + 1);
        }
        for (const beside of [{ day: 'numeric' }, { year: 'numeric' }]) {
          const dated = new Intl.DateTimeFormat(locale, { ...base, ...beside });
          const seen = new Map(), wholes = [];
          for (let month = 0; month < 12; month += 1) {
            const said = wordsAll(dated.format(new Date(Date.UTC(2020, month, 15)))).split(' ').filter(word => word && !/\d/u.test(word));
            wholes.push(said.join(' '));
            for (const word of new Set(said)) seen.set(word, seen.has(word) ? 0 : month + 1);
          }
          wholes.forEach((whole, month) => { if (whole && wholes.indexOf(whole) === wholes.lastIndexOf(whole)) note(whole, month + 1); });
          for (const [word, month] of seen) if (month > 0) note(word, month);
        }
      }
    } catch { /* a locale the platform lacks adds nothing */ }
  };
  // Fix round 2 (S4, the held-out HO1): month names in a language NEITHER the page nor the caller names. Asked only where
  // a month the caller declares found no option and the list shows words this rule could not read (so an ordinary fill
  // never pays for it): the platform's month names in the languages below join the table, EXCEPT a name that two of
  // them give to different months (Czech and Polish "listopad" is November, Croatian "listopad" is October).
  let broadened = false;
  const broaden = () => {
    if (broadened) return false;
    broadened = true;
    const table = months(), added = new Map();
    for (const locale of 'de fr es it pt nl sv da nb fi is pl cs sk hu ro bg hr sr sl lt lv et el tr ru uk he ar fa hi th vi id ms ja zh ko ca'.split(' ')) {
      namesOf(locale, (name, month) => {
        if (table.has(name)) return;
        if (added.has(name) && added.get(name) !== month) clash.add(name); else added.set(name, month);
      });
    }
    for (const [name, month] of added) if (!clash.has(name)) table.set(name, month);
    fromOne = null;
    indexedList = null;
    return true;
  };
  const monthIn = said => {
    if (!said) return null;
    if (months().has(said)) return months().get(said);
    const found = new Set();
    for (const word of said.split(' ')) {
      const number = /^\d{1,2}$/u.test(word) ? Number(word) : (months().get(word) ?? 0);
      if (number < 1 || number > 12) return null;
      found.add(number);
    }
    return found.size === 1 ? [...found][0] : null;
  };
  // The month a text's words NAME: the words but the numbers as ONE name ("كانون الثاني", a Thai short "ม.ค."), else
  // each word that is a name. undefined where no word is a name; null where its words name two months.
  const partsOf = text => {
    const parts = wordsAll(text).split(' ').filter(Boolean);
    return { numbers: parts.filter(word => /^\d+$/u.test(word)), lettered: parts.filter(word => !/^\d+$/u.test(word)) };
  };
  const nameOf = lettered => {
    if (lettered.length === 0) return undefined;
    if (months().has(lettered.join(' '))) return months().get(lettered.join(' '));
    const found = new Set(lettered.filter(word => months().has(word)).map(word => months().get(word)));
    return found.size === 0 ? undefined : found.size === 1 ? [...found][0] : null;
  };
  // What an option's words say of a month.
  //  - As before this round where every part of it is a month's name or a month's number and they agree ("07 - July").
  //  - A NAME in another script decides, with the numbers beside it: none, or the name's own number ("07 - июль"), or
  //    ONE number that is the list's own index ("6 - июль" in a list counted from 0: indexed, below). Beside any other
  //    number it is no month: "1 Ιουλ" is a day of July, "Ιουλ 2028" a month of a year. (The third review's NEW-B and
  //    NEW-C: a name that decided whatever stood beside it made a list of July's days one choice, its first row, and a
  //    list of months and years its first year.)
  //  - Latin words beside another script, alone, as before this round ("七月 July" is July); and a number whose only
  //    company is ONE sign as it is written ("7月", "7 월": a Korean syllable is three code points once decomposed).
  //  - A bare number beside words this rule does NOT read is the month's number only where the list counts its rows
  //    from one (countsFromOne, below), and where the caller declares a month only once the wider table of names has
  //    been asked (broaden): a name it gives decides first. (The review's D4: "6 - июль" unread was read as the sixth
  //    month. The second review's NEW-1: refusing every such number made "07 - يوليو" and "7 月份" unread, and a fill
  //    with no meaning then took the value attribute, the next month. The third review: read by its number BEFORE the
  //    wider names were asked, a Russian list numbered by its place gave December for July.)
  const monthOf = text => {
    const all = wordsAll(text), latin = words(text);
    const read = monthIn(all);
    if (read !== null) return read;
    const { numbers, lettered } = partsOf(text);
    if (all !== latin) {
      const name = nameOf(lettered);
      if (name === null) return null;
      if (name !== undefined) {
        if (numbers.every(number => /^\d{1,2}$/u.test(number) && Number(number) === name)) return name;
        return numbers.length === 1 && /^\d{1,2}$/u.test(numbers[0]) && Number(numbers[0]) <= 12 && indexed() ? name : null;
      }
      const byLatin = monthIn(latin);
      if (byLatin !== null && latin.split(' ').some(word => !/^\d+$/u.test(word))) return byLatin;
      if (byLatin !== null && [...all.replace(/[a-z0-9+ ]+/gu, '').normalize('NFC')].length <= 1) return byLatin;
    }
    const shown = shownNumber({ text });
    return shown !== null && shown >= 1 && shown <= 12 && countsFromOne() ? shown : null;
  };
  // Whether the caller declares a month (`meaning`, as `declared` below says it).
  const monthDeclared = meaning === 'month';
  // The bare number an option shows beside words this rule does not read (no word of it a name): of another script for
  // any caller, as before; Latin words too where the caller declares a month ("Tháng 7", "Month 7", "Mês 07": the
  // third review, lists the base filled by their value attributes).
  const shownNumber = option => {
    const { numbers, lettered } = partsOf(option.text);
    if (lettered.length === 0 || nameOf(lettered) !== undefined) return null;
    const latin = words(option.text);
    // (Another script stands beside the number or is written onto it, "7 月份" and "第7个月": its Latin reading is the number.)
    if (wordsAll(option.text) !== latin) return /^\d{1,2}$/u.test(latin) ? Number(latin) : null;
    return monthDeclared && numbers.length === 1 && /^\d{1,2}$/u.test(numbers[0]) ? Number(numbers[0]) : null;
  };
  // A name beside ONE number that is not its own: [month, number], else null.
  const besideIndex = option => {
    const { numbers, lettered } = partsOf(option.text);
    const name = nameOf(lettered);
    return typeof name === 'number' && numbers.length === 1 && /^\d{1,2}$/u.test(numbers[0]) && Number(numbers[0]) !== name ? [name, Number(numbers[0])] : null;
  };
  // Whether the list shows its own INDEX beside its months' names: its rows that show a name beside a number not the
  // name's own are three or more, name different months, and their numbers count on by one from row to row ("0 - январь"
  // to "11 - декабрь"; a list that starts at this month, numbered by place or by the month's index, 11 then 0). Days of
  // one month, one day of each month, and two dates that happen to follow each other are none of that.
  let indexedList = null;
  const indexed = () => {
    if (indexedList === null) {
      const pairs = every.map(besideIndex).filter(Boolean);
      indexedList = pairs.length >= 3 && new Set(pairs.map(pair => pair[0])).size === pairs.length
        && pairs.every((pair, at) => at === 0 || pair[1] === pairs[at - 1][1] + 1 || (pair[1] === 0 && pairs[at - 1][1] === 11));
    }
    return indexedList;
  };
  // Whether the list's bare numbers beside unread words count its rows from one, so that each IS its month's number:
  //  - every one of them 1 to 12, none a 0 (a list that shows a 0 beside a word shows its own index); a row without a
  //    value is the list's prompt and says nothing ("00 - الشهر": the third review, one such row unread every month);
  //  - four in five of the rows that show unread words show one (the third review's NEW-D: ONE row "7 - სხვა", "other",
  //    among bare names was July);
  //  - no row's own name stands beside another number (then the numbers are the list's index, in every row);
  //  - where the caller declares a month, only after the wider table of names was asked (a name decides first);
  //  - the words beside the numbers are THE SAME in every such row: a word for "month" ("Tháng 7", "Month 7", "Mês 07",
  //    "7 月份", "第7个月"), never a different word in each row. A different word in each row is a name this rule cannot
  //    read, and a number beside an unread name may be the row's place or the list's index as well as the month: a list
  //    that starts at August numbered by place shows "7." beside February (the fourth review: Basque, Irish, Georgian
  //    and some seventy other languages, with the page declaring another). Such a list is answered absent. (Asked for a
  //    DECLARED month, the saved value of a card or a birthday; a call that declares nothing is as it was.)
  // Asked of every option, a disabled one too (a past month).
  const carrierOf = option => wordsAll(option.text).replace(/\p{Nd}+/gu, ' ').replace(/\s+/gu, ' ').trim();
  let fromOne = null;
  const countsFromOne = () => {
    if (monthDeclared && !broadened) return false;
    if (fromOne === null) {
      const rows = every.filter(option => option.value !== '');
      const numbered = rows.filter(option => shownNumber(option) !== null);
      const shown = numbered.map(shownNumber);
      const worded = rows.filter(option => { const { lettered } = partsOf(option.text); return lettered.length > 0 && nameOf(lettered) === undefined && (monthDeclared || wordsAll(option.text) !== words(option.text)); });
      fromOne = shown.length > 0 && shown.every(number => number >= 1 && number <= 12) && shown.length >= Math.ceil(worded.length * 0.8)
        && !rows.some(option => besideIndex(option) !== null) && (!monthDeclared || new Set(numbered.map(carrierOf)).size === 1);
    }
    return fromOne;
  };
  // Whether an option's words NAME a month (the list's own kind, where no caller says it): as before this round for
  // Latin words; in another script, where the option reads as that month (a day of July names no month).
  const named = text => (wordsAll(text) === words(text)
    ? months().has(wordsAll(text)) || wordsAll(text).split(' ').some(word => !/^\d+$/u.test(word) && months().has(word))
    : typeof nameOf(partsOf(text).lettered) === 'number' && monthOf(text) !== null);
  // A year in four digits or two; two digits and four are the same year when their last two agree.
  const yearOf = text => {
    const said = words(text);
    return /^(?:19|20|21)\d{2}$/u.test(said) ? said : /^\d{2}$/u.test(said) ? said : null;
  };
  const sameYear = (left, right) => (left.length === 4 && right.length === 4 ? left === right : left.slice(-2) === right.slice(-2));
  // Fix round 2 (S4, the held-out HO2): a ONE-BOX expiry offered as a dropdown: a month and a year in one option
  // ("07 / 2028", "07/28", "2028-07", "Jul 2028", "0728"). Month first unless a four-digit year stands first. As "M/Y".
  const expiryOf = text => {
    const parts = wordsAll(text).split(' ').filter(Boolean);
    const whole = parts.length === 1 ? /^(\d{2})(\d{2}|(?:19|20|21)\d{2})$/u.exec(parts[0]) : null;
    const [first, second] = whole ? [whole[1], whole[2]] : parts.length === 2 ? parts : [null, null];
    if (first === null) return null;
    const yearFirst = /^(?:19|20|21)\d{2}$/u.test(first);
    const month = monthIn(yearFirst ? second : first), year = yearOf(yearFirst ? first : second);
    return month === null || year === null ? null : `${month}/${year}`;
  };
  const sameExpiry = (left, right) => left.split('/')[0] === right.split('/')[0] && sameYear(left.split('/')[1], right.split('/')[1]);
  let countryTable = null;
  const countries = () => {
    if (countryTable) return countryTable;
    countryTable = new Map();
    let display = null;
    try { display = new Intl.DisplayNames(['en'], { type: 'region' }); } catch { display = null; }
    for (const pair of 'ADAND AEARE AFAFG AGATG AIAIA ALALB AMARM AOAGO AQATA ARARG ASASM ATAUT AUAUS AWABW AXALA AZAZE BABIH BBBRB BDBGD BEBEL BFBFA BGBGR BHBHR BIBDI BJBEN BLBLM BMBMU BNBRN BOBOL BQBES BRBRA BSBHS BTBTN BVBVT BWBWA BYBLR BZBLZ CACAN CCCCK CDCOD CFCAF CGCOG CHCHE CICIV CKCOK CLCHL CMCMR CNCHN COCOL CRCRI CUCUB CVCPV CWCUW CXCXR CYCYP CZCZE DEDEU DJDJI DKDNK DMDMA DODOM DZDZA ECECU EEEST EGEGY EHESH ERERI ESESP ETETH FIFIN FJFJI FKFLK FMFSM FOFRO FRFRA GAGAB GBGBR GDGRD GEGEO GFGUF GGGGY GHGHA GIGIB GLGRL GMGMB GNGIN GPGLP GQGNQ GRGRC GSSGS GTGTM GUGUM GWGNB GYGUY HKHKG HMHMD HNHND HRHRV HTHTI HUHUN IDIDN IEIRL ILISR IMIMN ININD IOIOT IQIRQ IRIRN ISISL ITITA JEJEY JMJAM JOJOR JPJPN KEKEN KGKGZ KHKHM KIKIR KMCOM KNKNA KPPRK KRKOR KWKWT KYCYM KZKAZ LALAO LBLBN LCLCA LILIE LKLKA LRLBR LSLSO LTLTU LULUX LVLVA LYLBY MAMAR MCMCO MDMDA MEMNE MFMAF MGMDG MHMHL MKMKD MLMLI MMMMR MNMNG MOMAC MPMNP MQMTQ MRMRT MSMSR MTMLT MUMUS MVMDV MWMWI MXMEX MYMYS MZMOZ NANAM NCNCL NENER NFNFK NGNGA NINIC NLNLD NONOR NPNPL NRNRU NUNIU NZNZL OMOMN PAPAN PEPER PFPYF PGPNG PHPHL PKPAK PLPOL PMSPM PNPCN PRPRI PSPSE PTPRT PWPLW PYPRY QAQAT REREU ROROU RSSRB RURUS RWRWA SASAU SBSLB SCSYC SDSDN SESWE SGSGP SHSHN SISVN SJSJM SKSVK SLSLE SMSMR SNSEN SOSOM SRSUR SSSSD STSTP SVSLV SXSXM SYSYR SZSWZ TCTCA TDTCD TFATF TGTGO THTHA TJTJK TKTKL TLTLS TMTKM TNTUN TOTON TRTUR TTTTO TVTUV TWTWN TZTZA UAUKR UGUGA UMUMI USUSA UYURY UZUZB VAVAT VCVCT VEVEN VGVGB VIVIR VNVNM VUVUT WFWLF WSWSM YEYEM YTMYT ZAZAF ZMZMB ZWZWE'.split(' ')) {
      const code = pair.slice(0, 2);
      countryTable.set(code.toLowerCase(), code);
      countryTable.set(pair.slice(2).toLowerCase(), code);
      let name = null;
      try { name = display?.of(code) ?? null; } catch { name = null; }
      if (typeof name !== 'string' || name === code) continue;
      for (const form of [words(name), words(name.replace(/\([^)]*\)/gu, ' ')), words(name).replace(/^st /u, 'saint ')]) if (form) countryTable.set(form.replace(/^the /u, ''), code);
    }
    for (const row of 'antigua:AG|bolivia plurinational state of:BO|bonaire sint eustatius and saba:BQ|bosnia:BA|britain:GB|brunei darussalam:BN|burma:MM|cabo verde:CV|congo:CG|congo the democratic republic of the:CD|czech republic:CZ|democratic republic of congo:CD|democratic republic of the congo:CD|dr congo:CD|drc:CD|east timor:TL|falkland islands malvinas:FK|great britain:GB|heard island and mcdonald islands:HM|holland:NL|holy see:VA|holy see vatican city state:VA|hong kong:HK|iran islamic republic of:IR|ivory coast:CI|korea democratic people s republic of:KP|korea north:KP|korea republic of:KR|korea south:KR|lao people s democratic republic:LA|macao:MO|macau:MO|macedonia:MK|micronesia federated states of:FM|moldova republic of:MD|palestine:PS|palestine state of:PS|pitcairn:PN|republic of congo:CG|republic of korea:KR|republic of the congo:CG|russian federation:RU|saint helena ascension and tristan da cunha:SH|saint martin french part:MF|saint vincent and the grenadines:VC|sint maarten dutch part:SX|south georgia and the south sandwich islands:GS|st vincent and the grenadines:VC|swaziland:SZ|syrian arab republic:SY|taiwan province of china:TW|tanzania united republic of:TZ|trinidad:TT|turkey:TR|u k:GB|u s:US|u s a:US|uae:AE|uk:GB|united states minor outlying islands:UM|united states of america:US|us virgin islands:VI|usa:US|vatican:VA|venezuela bolivarian republic of:VE|viet nam:VN|virgin islands british:VG|virgin islands u s:VI|virgin islands us:VI'.split('|')) countryTable.set(row.slice(0, -3), row.slice(-2));
    return countryTable;
  };
  // A name with its code beside it ("United States (US)", "US - United States") is read by its parts, when they agree.
  const tableOf = table => text => {
    const whole = words(text).replace(/^the /u, '');
    if (!whole) return null;
    if (table.has(whole)) return table.get(whole);
    const bare = words(`${text ?? ''}`.replace(/\([^)]*\)/gu, ' ')).replace(/^the /u, '');
    if (bare && table.has(bare)) return table.get(bare);
    const parts = fold(text).split(/\s+[-–—|/:]\s+|[()[\]]/u).map(part => words(part).replace(/^the /u, '')).filter(Boolean);
    const found = new Set(parts.map(part => table.get(part) ?? null));
    return parts.length > 1 && found.size === 1 && !found.has(null) ? [...found][0] : null;
  };
  const countryOf = text => tableOf(countries())(text);
  // States by country, as ISO 3166-2 names them ("US-WA", "AU-WA"). A code or a name may belong to two countries ("WA",
  // "NT"): it then means both, until the option's own value ("AU-WA"), the rest of the list or the caller's country says which.
  let stateTable = null;
  const states = () => {
    if (stateTable) return stateTable;
    stateTable = new Map();
    const put = (key, meant) => { if (key && !(stateTable.get(key) ?? []).includes(meant)) stateTable.set(key, [...(stateTable.get(key) ?? []), meant]); };
    for (const [country, rows] of [['US', 'AL:Alabama|AK:Alaska|AZ:Arizona|AR:Arkansas|CA:California|CO:Colorado|CT:Connecticut|DE:Delaware|DC:District of Columbia|FL:Florida|GA:Georgia|HI:Hawaii|ID:Idaho|IL:Illinois|IN:Indiana|IA:Iowa|KS:Kansas|KY:Kentucky|LA:Louisiana|ME:Maine|MD:Maryland|MA:Massachusetts|MI:Michigan|MN:Minnesota|MS:Mississippi|MO:Missouri|MT:Montana|NE:Nebraska|NV:Nevada|NH:New Hampshire|NJ:New Jersey|NM:New Mexico|NY:New York|NC:North Carolina|ND:North Dakota|OH:Ohio|OK:Oklahoma|OR:Oregon|PA:Pennsylvania|RI:Rhode Island|SC:South Carolina|SD:South Dakota|TN:Tennessee|TX:Texas|UT:Utah|VT:Vermont|VA:Virginia|WA:Washington|WV:West Virginia|WI:Wisconsin|WY:Wyoming|PR:Puerto Rico|GU:Guam|VI:Virgin Islands|AS:American Samoa|MP:Northern Mariana Islands|AA:Armed Forces Americas|AE:Armed Forces Europe|AP:Armed Forces Pacific|DC:Washington DC|DC:Washington D C|DC:D C|VI:US Virgin Islands|VI:U S Virgin Islands'],
      ['CA', 'AB:Alberta|BC:British Columbia|MB:Manitoba|NB:New Brunswick|NL:Newfoundland and Labrador|NS:Nova Scotia|NT:Northwest Territories|NU:Nunavut|ON:Ontario|PE:Prince Edward Island|QC:Quebec|SK:Saskatchewan|YT:Yukon|NL:Newfoundland|YT:Yukon Territory|PE:PEI'],
      ['AU', 'NSW:New South Wales|VIC:Victoria|QLD:Queensland|WA:Western Australia|SA:South Australia|TAS:Tasmania|ACT:Australian Capital Territory|NT:Northern Territory']]) {
      for (const row of rows.split('|')) {
        const at = row.indexOf(':'), code = row.slice(0, at);
        put(code.toLowerCase(), `${country}-${code}`);
        put(words(row.slice(at + 1)), `${country}-${code}`);
      }
    }
    return stateTable;
  };
  // What a state's words can mean: every state the words name (one, or one per country that has the code).
  const stateMeanings = text => {
    const table = states();
    const iso = /^([a-z]{2})[-_]([a-z0-9]{1,3})$/u.exec(fold(text));
    if (iso && (table.get(iso[2]) ?? []).includes(`${iso[1].toUpperCase()}-${iso[2].toUpperCase()}`)) return [`${iso[1].toUpperCase()}-${iso[2].toUpperCase()}`];
    const whole = words(text).replace(/^the /u, '');
    if (!whole) return null;
    if (table.has(whole)) return table.get(whole);
    const bare = words(`${text ?? ''}`.replace(/\([^)]*\)/gu, ' ')).replace(/^the /u, '');
    if (bare && table.has(bare)) return table.get(bare);
    const parts = fold(text).split(/\s+[-–—|/:]\s+|[()[\]]/u).map(part => words(part).replace(/^the /u, '')).filter(Boolean);
    if (parts.length < 2 || parts.some(part => !table.has(part))) return null;
    const agreed = table.get(parts[0]).filter(meant => parts.every(part => table.get(part).includes(meant)));
    return agreed.length ? agreed : null;
  };
  // An option's: its words', narrowed by its own value where that is the ISO form ("AU-WA"), then by the countries the
  // list plainly holds (a list of American states that shows "WA" means Washington).
  let statesPresent = null;
  const ofCountry = (meanings, countries) => { const kept = meanings.filter(meant => countries.includes(meant.slice(0, 2))); return kept.length ? kept : meanings; };
  const stateOfOption = (text, raw = null) => {
    let meanings = stateMeanings(text);
    if (meanings === null) return null;
    const iso = /^([a-z]{2})[-_][a-z0-9]{1,3}$/iu.exec(`${raw ?? ''}`.trim());
    if (iso) meanings = ofCountry(meanings, [iso[1].toUpperCase()]);
    if (meanings.length > 1 && raw !== null) {
      statesPresent ??= [...new Set(list.map(option => stateMeanings(option.text) ?? (option.text === '' ? stateMeanings(option.value) : null))
        .filter(found => found !== null && new Set(found.map(meant => meant.slice(0, 2))).size === 1).map(found => found[0].slice(0, 2)))];
      if (statesPresent.length) meanings = ofCountry(meanings, statesPresent);
    }
    return meanings;
  };
  // A dial code: "+1", "United States (+1)"; bare digits ("1", "001") only where the caller says the list is dial codes.
  const dialOf = bare => text => {
    const said = fold(text);
    const plus = [...said.matchAll(/\+\s*(\d{1,4})(?!\d)/gu)].map(match => String(Number(match[1])));
    if (plus.length) return new Set(plus).size === 1 ? plus[0] : null;
    return bare && /^0{0,2}[1-9]\d{0,3}$/u.test(said) ? String(Number(said)) : null;
  };
  const same = (left, right) => left === right;
  const all = of => text => { const found = of(text); return found === null ? null : [found]; };
  // The country a caller gives for a state, by code or name.
  const wantedCountry = countryOf(settings?.country ?? '');
  // of(text, raw): what an option's words mean (raw: its own value attribute, read only where it narrows); wantedOf: what
  // the wanted words mean. merge: options that mean the same are one choice (a dial code is shared by countries, so not there).
  const KINDS = {
    month: { of: all(monthOf), wantedOf: all(monthOf), same, merge: true },
    year: { of: all(yearOf), wantedOf: all(yearOf), same: sameYear, merge: true },
    expiry: { of: all(expiryOf), wantedOf: all(expiryOf), same: sameExpiry, merge: true },
    country: { of: all(countryOf), wantedOf: all(countryOf), same, merge: true },
    state: { of: stateOfOption, wantedOf: text => { const found = stateMeanings(text); return found === null || wantedCountry === null ? found : ofCountry(found, [wantedCountry]); }, same, merge: true },
    'phone-code': { of: all(dialOf(meaning === 'phone-code')), wantedOf: all(dialOf(true)), same, merge: false },
  };
  // What the list itself is, when no caller says: read from the options' own words.
  const listKinds = () => {
    const rows = list.length > 1 && list[0].value === '' ? list.slice(1) : list;
    if (rows.length < 2) return [];
    const said = (of, option) => of(option.text) ?? (option.text === '' ? of(option.value) : null);
    const stateOf = text => stateMeanings(text);
    const share = of => rows.filter(option => said(of, option) !== null).length / rows.length;
    const kinds = [];
    const numbers = settings?.numbers !== false && meaning !== 'no-numbers';
    if ((numbers && rows.length === 12 && rows.every((option, index) => said(monthOf, option) === index + 1)) || rows.every(option => named(option.text))) kinds.push('month');
    if (share(text => (/^(?:19|20|21)\d{2}$/u.test(words(text)) ? words(text) : null)) >= 0.8
      // Two-digit years: a run of neighbours that is no count from 0 or 1 (days, months, hours and minutes are those).
      || (numbers && rows.every(option => /^\d{2}$/u.test(words(option.text || option.value)))
        && Math.min(Number(words(rows[0].text || rows[0].value)), Number(words(rows.at(-1).text || rows.at(-1).value))) > 1
        && rows.every((option, index) => index === 0 || Math.abs(Number(words(option.text || option.value)) - Number(words(rows[index - 1].text || rows[index - 1].value))) === 1))) kinds.push('year');
    if (share(countryOf) >= 0.8) kinds.push('country');
    if (share(stateOf) >= 0.8) kinds.push('state');
    if (share(dialOf(false)) >= 0.8) kinds.push('phone-code');
    return kinds;
  };

  const steps = Array.isArray(settings?.steps) ? settings.steps : ['text', 'meaning', 'value', 'number'];
  const declared = Object.hasOwn(KINDS, meaning) ? [meaning] : [];
  // What two rows mean, by the caller's kind and the list's own: the same thing, both ways.
  const saidBy = (of, option) => of(option.text, option.exact) ?? (option.text === '' ? of(option.value, option.exact) : null);
  let kindsHere = null;
  const meanSame = (left, right) => {
    kindsHere ??= [...new Set([...declared, ...listKinds()])];
    return kindsHere.some(kind => {
      const { of, same: alike } = KINDS[kind];
      const a = saidBy(of, left), b = saidBy(of, right);
      return a !== null && b !== null && a.every(item => b.some(other => alike(item, other))) && b.every(item => a.some(other => alike(item, other)));
    });
  };
  const sameRow = (left, right) => left === right || (left.raw === right.raw && (left.text === right.text || meanSame(left, right)));
  const decide = () => {
  if (steps.includes('exact')) {
    const hits = list.filter(option => option.exact === `${wanted ?? ''}`);
    const at = Number.isSafeInteger(settings?.index) ? hits.find(option => option.index === settings.index) ?? null : null;
    if (at) return { state: 'chosen', index: at.index, by: 'exact', same: hits.filter(hit => sameRow(hit, at)).map(hit => hit.index) };
    return one(hits, 'exact') ?? { state: 'absent' };
  }
  // Nothing wanted is the list's own empty choice, where it has exactly one.
  // (HIDDENMARKS01431 round 2: a wanted value that is format characters only is not the empty choice)
  if (want === '') return /\p{Cf}/u.test(`${wanted ?? ''}`) ? { state: 'absent' } : one(list.filter(option => option.value === ''), 'value') ?? { state: 'absent' };
  // 1. The visible text. Not where the same words mean another thing here: "WA" shown in a list of American states is no
  // choice for an Australian address (the caller's country, or the list's own, says which state the words are).
  const otherMeaning = option => declared.some(kind => {
    const meant = KINDS[kind].wantedOf(wanted), said = KINDS[kind].of(option.text, option.exact);
    return meant !== null && said !== null && !said.some(left => meant.some(right => KINDS[kind].same(left, right)));
  });
  const byText = steps.includes('text') ? one(list.filter(option => option.text === want && !otherMeaning(option)), 'text') : null;
  if (byText) return byText;
  // 2. The meaning: the caller's first, then the list's own.
  const byMeaning = () => {
  const inferred = steps.includes('meaning') ? listKinds() : [];
  for (const kind of (steps.includes('meaning') ? [...declared, ...inferred.filter(item => !declared.includes(item))] : [])) {
    const { of, wantedOf, same: alike, merge } = KINDS[kind];
    const meant = wantedOf(wanted);
    if (meant === null) continue;
    const hits = [];
    for (const option of list) {
      const said = of(option.text, option.exact) ?? (option.text === '' ? of(option.value, option.exact) : null);
      if (said !== null && said.some(left => meant.some(right => alike(left, right)))) hits.push({ ...option, said });
    }
    if (hits.length && !merge) return one(hits, kind);
    if (hits.length) {
      // One choice: every option here means exactly what the first means (or is its same row: one value, the same words).
      const first = hits[0];
      const alikeAll = (left, right) => left.every(item => right.some(other => alike(item, other)));
      return hits.every(hit => (hit.raw === first.raw && hit.text === first.text) || (alikeAll(hit.said, first.said) && alikeAll(first.said, hit.said)))
        ? { state: 'chosen', index: first.index, by: kind, same: hits.map(hit => hit.index) }
        : { state: 'ambiguous', indexes: hits.map(hit => hit.index), by: kind };
    }
    // The list is one of this kind, and none of its options means the wanted one: absent, whatever its value attributes say.
    if (inferred.includes(kind)) return { state: 'absent', of: kind };
  }
  return null;
  };
  let meaningful = byMeaning();
  // (S4, HO1) A declared month that found no option among words this rule did not read: once more, with the month names
  // of more languages. Where twelve options then read as the months in their order, all but at most two of them, the
  // list IS the months, and the wanted one is at its place (a name two languages give to different months is still there).
  if (meaningful === null && steps.includes('meaning') && declared.includes('month') && monthOf(wanted) !== null
    && list.some(option => /\p{L}/u.test(option.text) && monthOf(option.text) === null) && broaden()) {
    meaningful = byMeaning();
    const rows = list.length > 1 && list[0].value === '' ? list.slice(1) : list;
    const read = rows.map(option => monthOf(option.text));
    const known = read.filter(month => month !== null).length;
    // One word that happens to be a month's name somewhere proves nothing: the list must read as months, four in five.
    if (meaningful !== null && known < Math.ceil(rows.length * 0.8)) meaningful = null;
    // (The review's D1: by its place ONLY a row whose words are a name two languages give to different months. Any
    // other unread row at that place, a prompt with a value, an "Other", is no month: a list that lacks the wanted
    // month, its option disabled, answered that row as a success.)
    if (meaningful === null && rows.length === 12 && known >= 10 && read.every((month, at) => month === null || month === at + 1)) {
      const at = rows[monthOf(wanted) - 1];
      if (wordsAll(at.text).split(' ').some(word => clash.has(word))) meaningful = { state: 'chosen', index: at.index, by: 'month', same: [at.index] };
    }
  }
  if (meaningful) return meaningful;
  // A MONTH THE CALLER DECLARES IS CHOSEN BY WHAT AN OPTION SHOWS, NEVER BY THE VALUE BEHIND WORDS THIS RULE CANNOT READ
  // (fix round 2, B1; ruling 4's "ok only then"). Step 2 has passed, so an option that shows a letter here shows words that
  // are not the wanted month, or that this rule does not know (a language neither the page nor the caller names). Its
  // value attribute may count from 0 as easily as from 1: such an option is not asked by its value or its number, and a
  // list of them answers absent, with its words, for the agent to choose from.
  // (The review's D5 asked for the value where the list's values run 1 to 12 in order; the second review showed that this
  // brings back a wrong month as a success: a rolling list valued by place, another calendar's months, a list valued 0 to
  // 11 with its January disabled and an "Other" valued 12. So the order stands as written: absent, never the value. What
  // D5 lost is read by its WORDS instead: a name in the form a date writes it, Greek and Russian among them (namesOf).
  // D3: a number sign of a script this rule does not read is unread too.)
  const unread = option => declared.includes('month') && /\p{L}|(?![0-9])\p{N}/u.test(digits(option.text));
  const read = option => !unread(option);
  // 3. The value attribute.
  const byValue = steps.includes('value') ? one(list.filter(option => option.value === want && read(option)), 'value') : null;
  if (byValue) return byValue;
  // 4. The same whole number.
  if (steps.includes('number') && /^\d{1,9}$/u.test(want)) {
    const number = Number(want);
    const numbered = key => list.filter(option => /^\d{1,9}$/u.test(option[key]) && Number(option[key]) === number && read(option));
    const byNumber = one(numbered('text'), 'number') ?? one(numbered('value'), 'number');
    if (byNumber) return byNumber;
  }
  // (The review's D8: a plain absent, with no `of`. `of` says the LIST reads as a kind and lacks the wanted one; here
  // the list did not read at all, and the agent's own fill still asks its contained-words step: "3" in a list of
  // "1 month", "3 months", "12 months" under a label that says Month.
  // The second review: NOT where the list shows its own index beside words this rule cannot read ("6 - ივლისი", counted
  // from 0): the contained step would find the wanted number in the NEXT month's row. That list is a month list this
  // rule could not read, and the answer says so: absent of month, which the agent's dispatch (dispatchSelectChoice)
  // takes as final. (The third review: the agent's fill of a native dropdown, nativeSelectChoice, does not read `of`
  // and answers there as the base did.))
  if (declared.includes('month') && !countsFromOne() && every.some(option => shownNumber(option) !== null)) return { state: 'absent', of: 'month' };
  return { state: 'absent' };
  };
  const result = decide();
  if (result.state !== 'chosen' || settings?.whole !== true) return result;
  // Every option that is the chosen one's same choice: its same row, or one that means what it means.
  const chosen = list.find(option => option.index === result.index);
  const whole = new Set(result.same ?? [result.index]);
  for (const option of list) if (sameRow(option, chosen) || meanSame(option, chosen)) whole.add(option.index);
  return { ...result, same: [...whole].sort((left, right) => left - right) };
}

// The meaning a declared name gives a dropdown: an autofill name of the page's, or the broker's own name for a saved
// field. Anything else has none, and the option list speaks for itself.
export const SELECT_MEANINGS = Object.freeze({
  'cc-exp-month': 'month', 'bday-month': 'month', 'expiry month': 'month',
  'cc-exp-year': 'year', 'bday-year': 'year', 'expiry year': 'year',
  // (Fix round 2, S4: a one-box expiry, a month and a year in one option.)
  'cc-exp': 'expiry', expiry: 'expiry',
  country: 'country', 'country-name': 'country',
  'address-level1': 'state', state: 'state',
  'tel-country-code': 'phone-code',
});
export const selectMeaningOf = name => (typeof name === 'string' && Object.hasOwn(SELECT_MEANINGS, name.trim().toLowerCase()) ? SELECT_MEANINGS[name.trim().toLowerCase()] : null);
// Whether a field whose words state no meaning still lets its options' bare numbers speak (1-12 as months, 24-35 as
// years): it has no words of its own, or they say a date (the two unlabelled dropdowns under "Expiration date").
// (HIDDENMARKS01431 round 2: a label is read in the one form for compared text and, as before, with a format character as
// the space it was read as: either reading that states a meaning does.)
const labelReadings = label => (/\p{Cf}/u.test(`${label ?? ''}`) ? [`${label}`, `${label}`.replace(/\p{Cf}+/gu, ' ')] : [`${label ?? ''}`]);
export function selectNumbersSpeak(label) {
  return labelReadings(label).some(numbersSpeakIn);
}
function numbersSpeakIn(label) {
  const said = ` ${`${label ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()} `;
  return said.trim() === '' || / (?:exp|expiry|expires|expiration|expiring|date|valid|validity|until|thru|through|birth|birthday|born|dob|mm|yy|yyyy|month|year|card) /u.test(said);
}
// What a page field's words state, for a caller that passes one meaning along: the meaning (selectMeaningFrom); else null
// (the options speak for themselves, their bare numbers too); else 'no-numbers' (they speak by their words only).
export function selectMeaningStated({ autocomplete = null, label = null } = {}) {
  return selectMeaningFrom({ autocomplete, label }) ?? (selectNumbersSpeak(label) ? null : 'no-numbers');
}
// The meaning a page field states for the agent's own fill: its autocomplete name, else its label's plain words.
export function selectMeaningFrom({ autocomplete = null, label = null } = {}) {
  for (const token of `${autocomplete ?? ''}`.toLowerCase().split(/\s+/u)) {
    const meaning = selectMeaningOf(token);
    if (meaning) return meaning;
  }
  for (const reading of labelReadings(label)) {
    const meaning = meaningIn(reading);
    if (meaning) return meaning;
  }
  return null;
}
function meaningIn(label) {
  const said = ` ${`${label ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().replace(/[^a-z]+/gu, ' ').trim()} `;
  if (/ (?:country|dial(?:ing)?|calling|phone|area) code /u.test(said)) return 'phone-code';
  if (/ month | mm /u.test(said) && !/ year | yy | yyyy /u.test(said)) return 'month';
  if (/ year | yy | yyyy /u.test(said) && !/ month | mm /u.test(said)) return 'year';
  if (/ country /u.test(said)) return 'country';
  if (/ (?:state|province) /u.test(said)) return 'state';
  return null;
}
