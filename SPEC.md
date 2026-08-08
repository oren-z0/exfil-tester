Create a single page application called Basic Exfil Tester using Vite, Tailwind-Css and Alpine-Js, for generating fake PSBTs and comparing the signed transactions (using airgapped hardware wallets) to the expected result.

The website should be downloadable as a single html file, so it can be run offline. Buttons should include vector-icons. License should be MIT.

Below the title there should be a description of the purpose of the website, a link to the github repository (https://github.com/oren-z0/exfil-tester) and a warning that if this tool did not find any problem with the signed transactions, it does not mean that a hardware wallet with malicious firmware will not be able to exfil the seed in the future. For example, a custom firmware could start the exfil after X transactions, at specific block-height, on specific UTXOs, at specific range of amounts, custom multisig, etc.

Next there will be sections to fill the transaction details.
On every input blur, we should validate the input and show a red border if the input is invalid (with an error message below the input).
On every input change, if there was an error and the input becomes valid, the error should be removed. Changing the input should not create a new error - creating a new error should only happen on blur.

The first section should let the user enter a seed phrase, with a clear warning that real seed phrases, that have been used for real Bitcoin or will be used for real Bitcoin, should not be used here.
Next to the seed phrase input, there should be buttons to generate a random 12 words seed or a random 24 words seed.
Below the input there should be a QR code of the seed phrase, in a format that can be scanned by both SeedSigner (https://github.com/SeedSigner/seedsigner) and Specter DIY (https://github.com/cryptoadvance/specter-diy).
If they don't have a common QR code format, we will show two QR codes with a label "SeedSigner" and "Specter DIY" next to them.

The second section should be a section to choose the nLockTime (default 0). A button saying "random" should pick a random int between 900_000 and  2_000_000.

The third section should be a list of inputs that the transaction will spend.

Each input, represented by a row of inputs, should contain:
- UTXO ID: "<32 hex txid>:<vout>"
- Amount in sats
- Last part of derivation path. For the first impolementation, we will only support native-segwit: m/84h/0h/<account>h/<change>/<address_index>. The "m/84h/0h/" will appear before the text input.
- nSequence

The user should be able to add more rows or delete rows.
If there is only one row, the "Delete" button should be disabled.

A "generate random inputs" button should replace the list of inputs with 2-10 random inputs, with:
- random 32 hex txids and vouts ranging from 0 to 100
- amounts ranging from 2000 to 1_000_000_000 sats
- derivation paths which are only for account=0, but the change can be either 0 or 1 and the address_index can be any number between 0 and 500.
- nSequence of 0xfffffffd always.

Adding a new row should pick random values for it, following the rules above.

The fourth section should be a section to choose outputs. Each output row will have:
- Amount in sats
- Address or change derivation path, in the format of "m/84h/0h/<account>h/1/<address_index>". Here the "m/84h/0h/" will appear inside the text input. The blur validation should verify that the derivation path begins with "m/84h/0h/" and ends with "/<account>h/1/<address_index>" - otherwise it's a non-segwit change derivation path that we don't support (for now).

A "generate random outputs" button should replace the list of outputs with 2 outputs:
- One output will be a random amount between 600 and the total amount of inputs minus 742. The destination text-input will be a random bc1q native segwit address.
- The other output amount will be calculated by taking the total amount of inputs minus the amount of the first input. Say we got X, we should then subtract a random amount between 141 and min(X - 600, 5000). This will simulate the transaction fee. The destination text-input will be a random m/84h/0h/0h/1/<address_index> derivation path, with address_index between 0 and 500.

The order of the outputs will be random.

Adding a new row should leave the amount text-input empty, and fill the destination text-input with a random bc1q native segwit address.
Removing the last row shouild not be allowed.

Notice that in bitcoin transactions the total amount of outputs must be equal or less than the total amount of inputs. This should be validated in amount input of the last row.

The fifth section should select the PSBT version (0, 1, or 2). Default should be 2.

The sixth section should show the PSBT (when all the inputs and outputs are valid and it can be built). Transaction version should be 2.
- A readonly textarea showing the PSBT in base64 format. Clicking it should select the entire text so it can be copied to the clipboard. There should also be a copy vector-icon button next to it, and when copying the text-area a tooltip should appear saying "Copied to clipboard".
- An animated sequence of QR codes that can be scanned by SeedSigner (https://github.com/SeedSigner/seedsigner) and Specter DIY (https://github.com/cryptoadvance/specter-diy). If they don't have a common QR code format, we will show two animated QR codes with a label "SeedSigner" and "Specter DIY" next to them. I think there is a Bitcoin-specific animated QR code format called BBQr, but I'm not sure if any of these wallets support it.

The seventh section should be the expected signed transactions, according to each wallet. I know that different wallets use different algorithms for choosing the nonce. Research the different algorithms, and show a list of possible expected signed transactions. They should be displayed in a readonly textarea, and the name of the format/wallet below the text area.

The last section should be a text input allowing the user to paste the signed transaction that the hardware wallet returned, or upload it as a file (should be converted to hex if it comes in a binary format).
Drag & drop of a file should also be supported.

There should also be a button to open the camera and scan a QR code (or a sequence of QR codes) from the air-gapped hardware wallet. Notice that different wallets use different QR code formats.
While scanning a sequence of animated QR codes, it's good to show the progress in precentages.
I believe that in some browsers, if you open the page as an html file, it's impossible for the website to access the camera. So below the camera button there should be text explaining that opening the camera might not work if the file is opened directly, and how to run a local server to serve the website on localhost using `python -m http.server 8000`.

Finally there should be a Summary section. If the hardware wallet returned a signed transaction that matches one of the expected signed transactions, the summary should be green and say "The signed transaction matches the expected signed transaction of <wallet/format name>".
If not, the summary should be red and say "The signed transaction does not match any of the expected signed transactions".
In the last case, a description should calm the user down and say that this doesn't necessarily mean that the hardware wallet is malicious. Maybe it's a different air-gapped hardware wallet that we didn't test, or maybe it's a new firmare version that uses a different algorithm for choosing the nonce. Better ask online forums, giving the fake seed, fake PSBT and the signed transaction that the hardware wallet returned.

Not all javascript libraries compile way to frontend alpine-js. You can get inspiration for how to construct PSBTs from projects like https://github.com/oren-z0/bitcoin-flow

In the bottom of the page there should be vector-icon and text saying "Follow me on Nostr" that should be a link to my nostr profile: https://njump.to/nprofile1qqsrx9hzmz8lj8ss38r4lmkumza2yfvtg4z45wc4dtmp04lv0x69legpzpmhxue69uhkummnw3ezumt0d5hszrnhwden5te0dehhxtnvdakz7qgkwaehxw309amk7apwdehhxarj9ecxzun50yhsmpzvq3

Also develop tests and execute them.
