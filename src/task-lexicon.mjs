/** Closed, generic English vocabulary. No sites, brands, or city gazetteer. */
export const TASK_STOP_WORDS = new Set(`a an and any at be by for from get i in is it me my of on or please the to want with find list look search need results result item items option options product products service services show display view choose pick select book reserve return limit only would like this these good place nightly rate near around open include filter browse costing priced rated lasting weighing that take with per day night out set arrange schedule fly travel leave come back availability first then now`.split(' '));
export const UNPARSED_CUES = new Set(`not except unless excluding without versus alternatively either neither nor must never exactly approximately inexpensive best later sooner`.split(' '));
export const MONTHS = Object.freeze({ jan: 0, january: 0, feb: 1, february: 1, mar: 2, march: 2, apr: 3, april: 3, may: 4, jun: 5, june: 5, jul: 6, july: 6, aug: 7, august: 7, sep: 8, sept: 8, september: 8, oct: 9, october: 9, nov: 10, november: 10, dec: 11, december: 11 });
export const NUMBER_WORDS = Object.freeze({ a: 1, an: 1, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12 });
export const WEEKDAYS = Object.freeze({ sunday: 0, monday: 1, tuesday: 2, wednesday: 3, thursday: 4, friday: 5, saturday: 6 });
export const STATE_CODES = Object.freeze('AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC AB BC MB NB NL NS NT NU ON PE QC SK YT ACT NSW NT QLD SA TAS VIC WA'.split(' '));
export const STATES = Object.freeze('Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|Florida|Georgia|Hawaii|Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|Michigan|Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|New Mexico|New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|Rhode Island|South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|West Virginia|Wisconsin|Wyoming|District of Columbia'.split('|'));
export const PROVINCES = Object.freeze('Alberta|British Columbia|Manitoba|New Brunswick|Newfoundland and Labrador|Nova Scotia|Northwest Territories|Nunavut|Ontario|Prince Edward Island|Quebec|Saskatchewan|Yukon|Australian Capital Territory|New South Wales|Northern Territory|Queensland|South Australia|Tasmania|Victoria|Western Australia'.split('|'));
// Long country labels are spelling aliases, not permission to ignore a
// conflicting country. Keep the compiler vocabulary and field comparison shared.
export const COUNTRY_ALIASES = Object.freeze({
  'United States of America': 'United States',
  'United Kingdom of Great Britain and Northern Ireland': 'United Kingdom',
  'Commonwealth of Australia': 'Australia',
  'Federal Republic of Germany': 'Germany', 'French Republic': 'France',
  'Italian Republic': 'Italy', 'Kingdom of Spain': 'Spain', 'Portuguese Republic': 'Portugal',
  'Kingdom of the Netherlands': 'Netherlands', 'Kingdom of Belgium': 'Belgium',
  'Grand Duchy of Luxembourg': 'Luxembourg', 'Swiss Confederation': 'Switzerland',
  'Republic of Austria': 'Austria', 'Kingdom of Denmark': 'Denmark',
  'Kingdom of Sweden': 'Sweden', 'Kingdom of Norway': 'Norway',
  'Republic of Finland': 'Finland', 'Republic of Iceland': 'Iceland',
  'Republic of Poland': 'Poland', 'Slovak Republic': 'Slovakia',
  'Republic of Bulgaria': 'Bulgaria', 'Hellenic Republic': 'Greece',
  'Republic of Croatia': 'Croatia', 'Republic of Slovenia': 'Slovenia',
  'Republic of Serbia': 'Serbia', 'Republic of Albania': 'Albania',
  'Republic of Armenia': 'Armenia', 'Republic of Turkey': 'Turkey',
  "People's Republic of China": 'China', 'Republic of Korea': 'South Korea',
  'Republic of India': 'India', 'Islamic Republic of Pakistan': 'Pakistan',
  "People's Republic of Bangladesh": 'Bangladesh',
  'Democratic Socialist Republic of Sri Lanka': 'Sri Lanka',
  'Federal Democratic Republic of Nepal': 'Nepal', 'Kingdom of Thailand': 'Thailand',
  'Socialist Republic of Vietnam': 'Vietnam', 'Republic of Singapore': 'Singapore',
  'Republic of Indonesia': 'Indonesia', 'Republic of the Philippines': 'Philippines',
  'United Mexican States': 'Mexico', 'Federative Republic of Brazil': 'Brazil',
  'Argentine Republic': 'Argentina', 'Republic of Chile': 'Chile',
  'Republic of Peru': 'Peru', 'Republic of Colombia': 'Colombia',
  'Republic of Ecuador': 'Ecuador', 'Oriental Republic of Uruguay': 'Uruguay',
  'Republic of Costa Rica': 'Costa Rica', 'Republic of Panama': 'Panama',
  'Republic of South Africa': 'South Africa', 'Arab Republic of Egypt': 'Egypt',
  'Kingdom of Morocco': 'Morocco', 'Republic of Kenya': 'Kenya',
  'United Republic of Tanzania': 'Tanzania', 'Federal Republic of Nigeria': 'Nigeria',
  'Republic of Ghana': 'Ghana', 'State of Israel': 'Israel',
  'Hashemite Kingdom of Jordan': 'Jordan', 'Lebanese Republic': 'Lebanon',
  'Kingdom of Saudi Arabia': 'Saudi Arabia', 'State of Qatar': 'Qatar',
});
export const COUNTRIES = Object.freeze([...new Set([
  ...'United States|USA|Canada|United Kingdom|England|Scotland|Wales|Northern Ireland|Ireland|Australia|New Zealand|Germany|France|Italy|Spain|Portugal|Netherlands|Belgium|Luxembourg|Switzerland|Austria|Denmark|Sweden|Norway|Finland|Iceland|Poland|Czech Republic|Slovakia|Hungary|Romania|Bulgaria|Greece|Croatia|Slovenia|Serbia|Albania|Ukraine|Turkey|Armenia|Georgia|Japan|China|South Korea|India|Pakistan|Bangladesh|Sri Lanka|Nepal|Thailand|Vietnam|Singapore|Malaysia|Indonesia|Philippines|Mexico|Brazil|Argentina|Chile|Peru|Colombia|Ecuador|Uruguay|Costa Rica|Panama|South Africa|Egypt|Morocco|Kenya|Tanzania|Nigeria|Ghana|Israel|Jordan|Lebanon|Saudi Arabia|United Arab Emirates|Qatar'.split('|'),
  ...Object.keys(COUNTRY_ALIASES),
])]);
export const PLACE_WORDS = Object.freeze([...new Set([...STATES, ...PROVINCES, ...COUNTRIES])].sort((a, b) => b.length - a.length));
// A proposed mapping records a cue without inventing a supported refine sort.
export const SORT_WORDS = Object.freeze([
  ['most recent', 'date'], ['most current', 'date', 'proposed'],
  ['most favorited', '-favorites', 'proposed'], ['most favourited', '-favorites', 'proposed'],
  ['most frequently asked', '-frequency', 'proposed'], ['most popular', '-popularity', 'proposed'],
  ['highest guest ratings', 'rating'], ['highest user ratings', 'rating'],
  ['best amenities', '-amenities', 'proposed'], ['best value', '-value', 'proposed'],
  ['most expensive', '-price'], ['highest price', '-price'], ['lowest price', 'price'], ['cheapest', 'price'], ['priciest', '-price'],
  ['highest rated', 'rating'], ['best rated', 'rating'], ['top rated', 'rating'], ['lowest rated', '-rating'],
  ['newest', 'date'], ['oldest', '-date'], ['nearest', 'distance'], ['closest', 'distance'], ['farthest', '-distance'], ['furthest', '-distance'],
  ['lowest mileage', 'mileage'], ['highest mileage', '-mileage'],
  ['largest', '-area', 'proposed'], ['smallest', 'size', 'proposed'], ['fastest', 'delivery time', 'proposed'],
  ['shortest', 'distance', 'proposed'], ['longest', '-duration', 'proposed'], ['lightest', 'weight', 'proposed'], ['heaviest', '-weight', 'proposed'],
  ['most reviewed', '-reviews', 'proposed'], ['least reviewed', 'reviews', 'proposed'], ['earliest', 'departure time', 'proposed'], ['latest', '-return time', 'proposed'], ['best-selling', '-sales', 'proposed'],
]);
// An explicit sort phrase (C9): the words of a field, as sortWanted (src/browser-page-facets.mjs) names it, and the
// words of a direction. A direction may itself name its field ("oldest to newest"); `pair` marks a "this to that"
// order, and `bare` the pairs whose own words say both the field and the way, so they need no sort verb.
const SORT_TO = '\\s*(?:[\\u2010-\\u2014-]+|→|[\\s\\u2010-\\u2014-]+to[\\s\\u2010-\\u2014-]+)\\s*';
export const SORT_PHRASE_FIELDS = Object.freeze([
  ['price', 'prices?|pricing|costs?|fares?'], ['mileage', 'mileage'], ['distance', 'distance'], ['year', '(?:model\\s+)?years?'],
  ['rating', '(?:(?:guest|user|customer|star|average|review)\\s+)?ratings?|stars'], ['popularity', 'popularity'],
  ['date', '(?:(?:release|publication|posting|listing|upload)\\s+)?dates?(?:\\s+(?:posted|added|listed|published))?'],
  ['name', 'names?|titles?|alphabetical(?:ly)?'], ['discount', 'discounts?'],
]);
export const SORT_PHRASE_WAYS = Object.freeze([
  [`low(?:est)?${SORT_TO}high(?:est)?`, 'asc', null, 'pair'], [`high(?:est)?${SORT_TO}low(?:est)?`, 'desc', null, 'pair'],
  ['ascending(?:\\s+order)?', 'asc'], ['descending(?:\\s+order)?', 'desc'], ['increasing(?:\\s+order)?', 'asc'], ['decreasing(?:\\s+order)?', 'desc'],
  ['(?:lowest|low|smallest|fewest)\\s+first', 'asc'], ['(?:highest|high|largest)\\s+first', 'desc'],
  [`a${SORT_TO}z`, 'asc', 'name', 'pair'], [`z${SORT_TO}a`, 'desc', 'name', 'pair'],
  [`old(?:est)?${SORT_TO}new(?:est)?`, 'asc', 'date', 'bare'], [`new(?:est)?${SORT_TO}old(?:est)?`, 'desc', 'date', 'bare'],
  [`cheapest${SORT_TO}(?:most\\s+expensive|priciest)`, 'asc', 'price', 'bare'], [`(?:most\\s+expensive|priciest)${SORT_TO}cheapest`, 'desc', 'price', 'bare'],
  [`(?:nearest|closest)${SORT_TO}(?:farthest|furthest)`, 'asc', 'distance', 'bare'], [`(?:farthest|furthest)${SORT_TO}(?:nearest|closest)`, 'desc', 'distance', 'bare'],
  ['(?:oldest|earliest)\\s+first', 'asc', 'date'], ['(?:newest|latest|most\\s+recent)\\s+first', 'desc', 'date'],
  ['cheapest\\s+first', 'asc', 'price'], ['(?:most\\s+expensive|priciest)\\s+first', 'desc', 'price'],
  ['(?:nearest|closest)\\s+first', 'asc', 'distance'], ['(?:farthest|furthest)\\s+first', 'desc', 'distance'],
]);
// The way a field alone sorts (sortWanted's): a want of the field goes this way, "-field" the other.
export const SORT_FIELD_WAY = Object.freeze({ price: 'asc', mileage: 'asc', distance: 'asc', name: 'asc', date: 'desc', year: 'desc',
  rating: 'desc', popularity: 'desc', discount: 'desc' });
// Patterns are ordered longest first: millilitres are never interpreted as litres.
export const UNITS = Object.freeze([
  ['USD', 'price', '\\$|USD\\b|dollars?\\b'], ['EUR', 'price', '€|EUR\\b|euros?\\b'], ['GBP', 'price', '£|GBP\\b|pounds? sterling\\b'], ['CAD', 'price', 'CAD\\b'], ['JPY', 'price', '¥|JPY\\b|yen\\b'],
  ['sq ft', 'area', 'square feet\\b|sq\\.?\\s*ft\\b'], ['cu ft', 'capacity', 'cu\\.?\\s*ft\\b|cubic feet\\b'],
  ['mL', 'capacity', 'ml\\b|millilit(?:er|re)s?\\b'], ['L', 'capacity', 'lit(?:er|re)s?\\b|L\\b'],
  ['in', 'size', 'inches\\b|inch\\b|in\\b'], ['ft', 'width', 'feet\\b|ft\\b'], ['cm', 'height', 'cm\\b|centimet(?:er|re)s?\\b'],
  ['kg', 'weight', 'kg\\b|kilograms?\\b'], ['lb', 'weight', 'lbs?\\b|pounds?\\b'],
  ['km', 'distance', 'km\\b|kilomet(?:er|re)s?\\b'], ['mi', 'distance', 'miles?\\b|mi\\b'],
  ['min', 'duration', 'minutes?\\b|mins?\\b'], ['h', 'duration', 'hours?\\b|hrs?\\b'],
  ['yr', 'duration', 'years?\\b|yrs?\\b'], ['letters', 'length', 'letters?\\b'], ['critics', 'critic reviews', '(?:critic reviews|critics)\\b'],
  ['W', 'power', 'watts?\\b|W\\b'], ['lm', 'brightness', 'lumens?\\b|lm\\b'], ['stars', 'rating', 'stars?\\b'],
]);
export const COUNT_NAMES = Object.freeze([
  ['adults', 'adults?'], ['children', 'children|child|kids?'], ['infants', 'infants?|bab(?:y|ies)'], ['guests', 'people|guests?'],
  ['rooms', 'rooms?'], ['passengers', 'passengers?|travellers?|travelers?'], ['seats', 'seats?'], ['tickets', 'tickets?'], ['bedrooms', 'bedrooms?'], ['quantity', 'units?|copies'],
]);
export const TOGGLES = Object.freeze([
  ['hiring immediately', 'hiring immediately', true],
  ['free cancellation', 'free cancellation', true], ['health insurance', 'health insurance', true],
  ['free shipping', 'free[ -]shipping', true], ['free delivery', 'free[ -]delivery', true], ['in stock', 'in[ -]stock', true],
  ['pet friendly', 'pet[ -]friendly', true], ['smoking', 'non[ -]smoking', false], ['gluten free', 'gluten[ -]free', true],
  ['sold out', 'sold[ -]out', true], ['refundable', 'refundable', true], ['electric', 'electric', true], ['remote', 'remote', true],
  ['wheelchair accessible', 'wheelchair accessible', true], ['waterproof', 'waterproof', true], ['pool', 'pool', true], ['quiet', 'quiet', true],
  ['automatic transmission', 'automatic transmission', true], ['parking', 'parking', true], ['wifi', 'wi[ -]?fi', true], ['balcony', 'balcony', true],
]);
export const COLORS = Object.freeze('red blue black green navy silver white yellow orange purple pink brown gray grey gold beige'.split(' '));
export const SHOW_ATTRIBUTES = Object.freeze('seller rating|nutrition facts|cancellation policy|battery health|ingredients|return policy|school rating|accessibility details|fabric composition|delivery estimate|warranty terms|size chart|name|names|phone numbers|price|prices|details|description|reviews|rating|availability|address|phone number|hours|specifications'.split('|').sort((a, b) => b.length - a.length));

// Residual semantic requirements must never be treated as harmless subject words.
// These cues do not authorize a condition; they keep an unsupported request open.
export const TASK_COUNT_CUES = new Set(`zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty thirty forty fifty sixty seventy eighty ninety hundred thousand million dozen couple few several many each both all`.split(' '));
export const TASK_DETAIL_CUES = new Set(['phone', ...SHOW_ATTRIBUTES.flatMap(name => name.split(' '))]);
export const ANSWER_MEMBER_NOUNS = Object.freeze('results|items|options|products|listings|hotels|restaurants|apartments|homes|cars|flights|events|books|shoes|cameras|dealers|places'.split('|'));
