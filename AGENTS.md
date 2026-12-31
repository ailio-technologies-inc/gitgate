# gitgate: notes for agents

Start with `README.md`, then the code and tests for the area you are changing.

## Always use Ailio's shared infrastructure

This is for work done by Ailio. Outside contributors can ignore it.

- **Use what Ailio already runs** for hosting, DNS, signing, keys, monitoring and shared code. Don't set up a new server, vendor account, key or service for this project alone. The workflows already in this repo stand.
- **Change shared settings in Ailio's infrastructure code,** never only in a provider's console or on a machine.
- **Nothing fits?** Ask the owner before adding something separate.
- **Keep this repo free of private details:** no keys, machine names or internal addresses.
