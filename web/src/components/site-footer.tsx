type FooterItem = { text: string; url?: string }

export function SiteFooter({ items }: { items: FooterItem[] }) {
  if (!items.length) return null
  return (
    <footer className="mt-auto flex flex-wrap justify-center gap-x-4 gap-y-2 px-4 py-5 text-center text-[13px] wrap-anywhere text-muted-foreground">
      {items.map(({ text, url }, index) =>
        url ? (
          <a
            key={index}
            href={url}
            rel="noreferrer"
            className="text-primary underline underline-offset-3 focus-visible:outline-2 focus-visible:outline-offset-3"
          >
            {text}
          </a>
        ) : (
          <span key={index}>{text}</span>
        )
      )}
    </footer>
  )
}
