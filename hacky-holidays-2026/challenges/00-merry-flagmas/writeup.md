# Merry Flagmas — Write-up

## Challenge overview

Merry Flagmas is a short community challenge that introduces players to the HackingHub Discord server and the dedicated Hacky Holidays discussion channel. It does not require a lab and does not contain a software vulnerability.

## Solution

1. Open the Discord invitation linked from the challenge page.
2. Join the HackingHub Discord server.
3. Navigate to the dedicated Hacky Holidays channel.
4. Send the following command exactly as shown:

   ```text
   !MerryFlagmas
   ```

5. The separately managed event bot responds with the flag. Its literal value is intentionally omitted here.
6. Submitting the bot's response completed the challenge.

## Notes

There is no vulnerability to discover or exploit. The challenge is intentionally designed as a quick onboarding activity that helps participants find the event's community channel. In a production Discord bot, command access and response visibility should be configured deliberately, bot credentials should be kept secret, and rate limiting should be used to prevent abuse.
