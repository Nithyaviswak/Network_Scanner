"""Project banner shown by the legacy command-line entry point."""


def banner() -> None:
    """Print the Network Scanner ASCII banner."""
    print(
        """

\t\t@@@  @@@  @@@@@@@@  @@@@@@@  @@@@@@@   @@@@@@@    @@@@@@   @@@@@@@   @@@@@@@@
\t\t@@@@ @@@  @@@@@@@@  @@@@@@@  @@@@@@@@  @@@@@@@@  @@@@@@@@  @@@@@@@@  @@@@@@@@
\t\t@@!@!@@@  @@!         @@!    @@!  @@@  @@!  @@@  @@!  @@@  @@!  @@@  @@!
\t\t!@!!@!@!  !@!         !@!    !@!  @!@  !@!  @!@  !@!  @!@  !@   @!@  !@!
\t\t@!@ !!@!  @!!!:!      @!!    @!@@!@!   @!@!!@!   @!@  !@!  @!@!@!@   @!!!:!
\t\t!@!  !!!  !!!!!:      !!!    !!@!!!    !!@!@!    !@!  !!!  !!!@!!!!  !!!!!:
\t\t!!:  !!!  !!:         !!:    !!:       !!: :!!   !!:  !!!  !!:  !!!  !!:
\t\t:!:  !:!  :!:         :!:    :!:       :!:  !:!  :!:  !:!  :!:  !:!  :!:
\t\t ::   ::   :: ::::     ::     ::       ::   :::  ::::: ::   :: ::::   :: ::::
\t\t::    :   : :: ::      :      :         :   : :   : :  :   :: : ::   : :: ::

\t\tAUTHOR: SHAWN MICHAEL A. SUDARIA
\t\tVERSION 1.4.0
        \n\n\n"""
    )


# Backwards compatibility with the old PascalCase name.
Banner = banner


if __name__ == "__main__":
    banner()
